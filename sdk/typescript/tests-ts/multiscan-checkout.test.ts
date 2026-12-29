import { collidingInodes } from "./support/colliding-inodes.js";
import { nodeCommand } from "./support/shell.js";
import { parseJsonLines, readJsonLines, jsonLines } from "./support/json.js";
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
import { delimiter, dirname, join } from "node:path";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import {
  resolveTrustedExecutable,
  withProtectedExecutableRoots,
} from "../src/trusted-executable.js";
import { localFetchProtectionRoots } from "../src/local-git-metadata.js";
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
  client,
  results,
} from "./support/multiscan.js";

const {
  cleanup,
  fixture,
  repositoryFixture,
  temporaryDirectory,
  completedScan,
  completeRun,
  options,
} = createMultiscanFixtures();
const testPosix = process.platform === "win32" ? test.skip : test;

afterEach(cleanup);

function isolatedTest(name: string, run: () => Promise<void>) {
  test(name, async () => {
    if (!runTestInSubprocess(import.meta.path, name)) await run();
  });
}

function failRemoval(path: string | RegExp, before?: () => Promise<void>) {
  const remove = filesystem.rm;
  return spyOn(filesystem, "rm").mockImplementation(async (...args) => {
    const target = String(args[0]);
    if (typeof path === "string" ? target === path : path.test(target)) {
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

// Simulate distinct Windows file IDs that round to the same Number.
const alreadyRunning = "A multiscan supervisor is already running.";
const deadPid = 999_999_999;
const expire = (path: string) => {
  const old = new Date(performance.timeOrigin - 120_000);
  return utimes(path, old, old);
};

describe("multiscan", () => {
  async function expectProtectedSource(
    source: string,
    { path, revision }: Awaited<ReturnType<typeof repository>>,
  ) {
    expect(git(path, "ls-remote", source, "HEAD")).toBe(`${revision}\tHEAD`);
    const host = dirname(path);
    const tool = process.platform === "win32" ? "git.exe" : "git";
    await executable(join(path, tool), "#!/bin/sh\nexit 1\n");
    await executable(join(host, tool), "#!/bin/sh\nexit 0\n");
    const roots = await localFetchProtectionRoots(source);
    await withProtectedExecutableRoots(roots, async () => {
      const env = { PATH: [path, host].join(delimiter) };
      expect(await resolveTrustedExecutable("git", env, [])).toMatchObject({
        executable: join(host, tool),
      });
    });
  }

  test.each(["objects", "refs"])(
    "skips tools in a linked worktree's external %s directory",
    async (name) => {
      const root = await temporaryDirectory();
      const source = await repository(root, "source");
      const linked = join(root, "linked");
      git(source.path, "worktree", "add", "--detach", linked, source.revision);
      const entry = join(source.path, ".git", name);
      const storage = join(root, name);
      await rename(entry, storage);
      await linkDirectory(storage, entry);
      await expectProtectedSource(linked, { ...source, path: storage });
    },
  );

  testPosix.each(["FIFO", "stale commondir alias"])(
    "protects only the selected suffixed repository after a %s",
    async (kind) => {
      const root = await temporaryDirectory();
      const source = join(root, "source");
      const selected = await repository(root, "source.git");
      if (kind === "FIFO") {
        expect(Bun.spawnSync(["mkfifo", source]).exitCode).toBe(0);
      } else {
        await repository(root, "source");
        await writeFile(join(source, ".git", "commondir"), root + "/.\n");
      }
      await expectProtectedSource(source, selected);
    },
  );

  testPosix(
    "refuses a linked gitfile during local source discovery",
    async () => {
      const root = await temporaryDirectory();
      const source = join(root, "source");
      const pointer = join(root, "pointer");
      await writeFile(pointer, "gitdir: storage\n");
      await symlink(pointer, `${source}.git`);
      await expect(localFetchProtectionRoots(source)).rejects.toThrow(
        "Unexpected symbolic link in Git metadata",
      );
    },
  );

  testPosix.each([".", "objects/.."])(
    "protects a gitfile source traversing a symlinked .git/%s",
    async (suffix) => {
      const root = await temporaryDirectory();
      const selected = await repository(root, "checkout");
      const marker = join(selected.path, ".git");
      const storage =
        suffix === "." && process.platform === "linux"
          ? Buffer.concat([Buffer.from(`${root}/`), Buffer.of(0xff)])
          : join(root, "storage");
      await rename(marker, storage);
      await symlink(storage, marker);
      const outer = await repository(root, "outer");
      const alias = join(outer.path, "via");
      await symlink(selected.path, alias);
      const source = join(root, "alias");
      await writeFile(`${source}.git`, `gitdir: ${alias}/.git/${suffix}\n`);
      await expectProtectedSource(source, selected);
    },
  );

  test.skipIf(process.platform !== "linux")(
    "protects the suffixed source when the literal objects lookup exceeds Git's symlink limit",
    async () => {
      const root = await temporaryDirectory();
      const early = await repository(root, "source");
      const selected = await repository(root, "source.git");
      const objects = join(early.path, ".git", "objects");
      await rename(objects, join(root, "objects"));
      await symlink(join(root, "objects"), objects);
      // Linux follows 40 links. Only the unsuffixed objects path needs a 41st.
      await symlink(".", join(root, "hop"));
      await expectProtectedSource(
        join(root, "hop/".repeat(40), "source"),
        selected,
      );
    },
  );

  test("requires a bare host when selecting GitHub credentials", () => {
    expect(buildGitHubCredentialArgs(undefined)).toEqual([]);
    expect(buildGitHubCredentialArgs("GitHub.com:443")).toEqual(
      buildGitHubCredentialArgs("github.com"),
    );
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
    const campaign = options(paths, client(run), {
      scanOptionsByMode: { standard: { target: ["src"] } },
    });
    const summary = await runMultiscan(campaign);
    expect(await runMultiscan(campaign)).toMatchObject({
      completed: 2,
      skipped: 2,
      failed: 0,
    });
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
    const progress = mock();
    const configured = options(paths, client(run), { onProgress: progress });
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
      expect(progress).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "completed",
          error: "Multiscan checkout cleanup failed: Checkout in use",
        }),
      );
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
      "stubborn",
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
    const checkout = join(task, "attempt-2", "done");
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

  test("recovers a dispatched checkout interrupted before its first scan output", async () => {
    const { paths, source } = await repositoryFixture(
      "interrupted-checkout",
      "demo",
    );
    const checkout = join(paths.output, "checkouts", "demo");
    const run = mock(completeRun);
    const configured = options(paths, client(run), { maxAttempts: 1 });
    // Recreate a supervisor exit before cleanup and the first ledger append.
    {
      using _remove = failRemoval(checkout);
      const gitDir = join(source.path, ".git");
      const saved = join(source.path, "saved.git");
      await rename(gitDir, saved);
      const { resultsPath } = await runMultiscan(configured);
      expect(run).not.toHaveBeenCalled();
      await rename(saved, gitDir);
      await rm(resultsPath);
    }

    const recovered = await runMultiscan({
      ...configured,
      recoverScan: async () => undefined,
    });
    expect(recovered).toMatchObject({ completed: 1, skipped: 0, failed: 0 });
    expect(await results(recovered.resultsPath)).toMatchObject([
      { id: "demo", attempt: 2, status: "completed" },
    ]);
    await access(join(checkout, ".git"));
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
    const progress = mock();
    const summary = await runMultiscan(
      options(paths, client(run), { onProgress: progress }),
    );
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
    expect(progress).toHaveBeenCalledWith(
      expect.objectContaining({
        repository: "retry",
        attempt: 1,
        status: "failed",
        error: receipts[0]!["error"],
      }),
    );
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
    let contenderError: string | undefined;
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
      // Block this supervisor's heartbeat until the other process exits.
      contenderError = Bun.spawnSync([
        process.execPath,
        join(import.meta.dirname, "../src/cli.ts"),
        "bulk-scan",
        paths.input,
        "--output-dir",
        paths.output,
      ]).stderr.toString();
      await rename(lock, join(paths.output, ".lock.stale-interrupted"));
      await mkdir(lock);
      await writeFile(ownerPath, JSON.stringify(replacement));
      return completeRun(checkout, scan);
    };
    const summary = await runMultiscan(
      options(paths, client(run), { maxAttempts: 1 }),
    );
    expect(contenderError).toContain(alreadyRunning);
    expect(await results(summary.resultsPath)).toMatchObject([
      { status: "completed" },
    ]);
    expect(JSON.parse(await readFile(ownerPath, "utf8"))).toEqual(replacement);
  });

  test("preserves unrelated lock files and SQLite journals", async () => {
    const { paths } = await repositoryFixture("occupied");
    const directory = join(paths.output, ".supervisor");
    await mkdir(directory, { mode: 0o700, recursive: true });
    for (const suffix of ["", "-journal", "-wal", "-shm"]) {
      const file = join(directory, "lock.sqlite3" + suffix);
      await writeFile(file, "keep");
      await expect(
        runMultiscan(options(paths, client(completeRun))),
      ).rejects.toThrow("Invalid multiscan lock file");
      expect(await readFile(file, "utf8")).toBe("keep");
      await rm(file);
    }
  });

  const oldOwner = {
    pid: process.pid,
    hostname: hostname(),
    processStartedAt: performance.timeOrigin,
    ownerId: 'previous: "owner"',
  };
  test.each([
    ["incomplete", undefined],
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

  test.each([
    ["legacy", `{"pid":${process.pid},"pid":${deadPid}}`],
    [
      "legacy with escaped PID",
      `{"pid":${process.pid},"p\\u0069d":${deadPid}}`,
    ],
    [
      "modern",
      `{"pid":${deadPid},"hostname":"other-host","processStartedAt":1,"ownerId":"first","ownerId":"second"}`,
    ],
    [
      "invalid UTF-8",
      Buffer.from(
        `{"pid":${deadPid},"hostname":"other-host","processStartedAt":1,"ownerId":"\xff"}`,
        "latin1",
      ),
    ],
    [
      "non-finite start time",
      `{"pid":${deadPid},"hostname":"other-host","processStartedAt":1e999,"ownerId":"previous"}`,
    ],
  ] as const)("preserves malformed lease owners (%s)", async (_kind, owner) => {
    const { paths } = await repositoryFixture("ambiguous");
    const lock = join(paths.output, ".lock");
    await mkdir(lock, { recursive: true, mode: 0o700 });
    const path = join(lock, "owner.json");
    await writeFile(path, owner);
    await expire(path);
    await expect(
      runMultiscan(options(paths, client(completeRun))),
    ).rejects.toThrow(/unrecognized multiscan lock|valid UTF-8/u);
    expect(await readFile(path)).toEqual(Buffer.from(owner));
  });

  test("never reclaims a linked lock or unrelated lock contents", async () => {
    const { paths } = await repositoryFixture("unrelated");
    const lock = join(paths.output, ".lock");
    const other = join(paths.root, "private");
    await mkdir(paths.output);
    await mkdir(other);
    await writeFile(
      join(other, "owner.json"),
      JSON.stringify({ pid: deadPid }),
    );
    const claim = join(other, ".recovering");
    await writeFile(claim, "keep");
    await expire(claim);
    await linkDirectory(other, lock);
    const configured = options(paths, client(completeRun));
    await expect(runMultiscan(configured)).rejects.toThrow();
    expect(await readFile(claim, "utf8")).toBe("keep");
    await rm(lock);
    await mkdir(lock);
    for (const name of ["note", "owner.json", ".recovering"]) {
      const path = join(lock, name);
      await writeFile(path, "null");
      await expire(path);
      await expire(lock);
      await expect(runMultiscan(configured)).rejects.toThrow();
      expect(await readFile(path, "utf8")).toBe("null");
      await rm(path);
    }
  });

  test.each([".git fallback", "bare alias"])(
    "protects the Git source selected by %s",
    async (kind) => {
      const { paths, source } = await repositoryFixture("source.git", "repo");
      const requested = join(paths.root, "source");
      let storage = source.path;
      if (kind === "bare alias") {
        storage = join(paths.root, "storage.git");
        git(source.path, "clone", "--bare", "--quiet", source.path, storage);
        await linkDirectory(storage, requested);
      }
      expect(git(storage, "ls-remote", requested, "HEAD")).toBe(
        `${source.revision}\tHEAD`,
      );
      await writeFile(
        paths.input,
        `id,repository,revision\nrepo,${requested},${source.revision}\n`,
      );
      const outputDir = join(storage, "results");
      const configured = options(paths, client(completeRun));
      await expect(runMultiscan({ ...configured, outputDir })).rejects.toThrow(
        "protected scan root",
      );
      await expect(lstat(outputDir)).rejects.toMatchObject({ code: "ENOENT" });
      expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
    },
  );

  test("checks campaign output and repository links before creating files", async () => {
    const { paths, source } = await repositoryFixture("source");
    const external = join(paths.root, "external");
    await mkdir(external);
    const link = join(source.path, "redirect");
    await linkDirectory(external, link);
    const configured = options(paths, client(completeRun));
    for (const outputDir of [
      join(source.path, "results"),
      join(link, "results"),
      ...(process.platform === "win32" ? [] : [link + "/../escaped"]),
    ]) {
      await expect(
        runMultiscan({ ...configured, outputDir }),
      ).rejects.toThrow();
      await expect(lstat(outputDir)).rejects.toMatchObject({ code: "ENOENT" });
    }
    expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
  });

  test.each(["checkouts", ".supervisor", "artifacts"])(
    "refuses a source below campaign %s before taking the lock",
    async (managed) => {
      const { paths, source } = await repositoryFixture(
        join(managed, "repo"),
        "repo",
      );
      const before = await readdir(paths.root);
      await expect(
        runMultiscan({
          ...options(paths, client(completeRun)),
          outputDir: paths.root,
        }),
      ).rejects.toThrow("protected scan root");
      expect(await readdir(paths.root)).toEqual(before);
      expect(git(source.path, "rev-parse", "HEAD")).toBe(source.revision);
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

  test("can retry immediately if cleanup of a stale lease fails", async () => {
    const { paths } = await repositoryFixture("stale-cleanup");
    const lock = join(paths.output, ".lock");
    await mkdir(lock, { recursive: true });
    await expire(lock);
    const configured = options(paths, client(completeRun));
    {
      using _remove = failRemoval(/\.lock\.stale-/u);
      await expect(runMultiscan(configured)).rejects.toThrow("Checkout in use");
    }
    expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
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

  isolatedTest("skips repository shims and keeps Git credentials", async () => {
    const paths = await fixture();
    const first = await repository(paths.root, "first");
    const second = await repository(paths.root, "second");
    const linked = join(paths.root, "linked");
    git(second.path, "worktree", "add", "--detach", linked, second.revision);
    // Fetch skips the malformed checkout and follows the suffixed gitfile.
    const alias = await repository(paths.root, "alias");
    await writeFile(join(alias.path, ".git", "HEAD"), "invalid\n");
    const metadata = git(linked, "rev-parse", "--absolute-git-dir");
    const gitfile = `${alias.path}.git`;
    if (process.platform === "linux") {
      // Git follows raw POSIX bytes in a gitfile before resolving symlinks.
      const raw = Buffer.concat([
        Buffer.from(`${paths.root}/`),
        Buffer.from([0xff]),
      ]);
      const admin = Buffer.concat([Buffer.from(metadata), Buffer.of(0xff)]);
      await rename(metadata, admin);
      // Keep gitdir a regular file. Its relative target uses all 40 Linux
      // symlink hops, so it must resolve from the actual admin directory.
      const backlink = Buffer.concat([admin, Buffer.from("/gitdir")]);
      await symlink(".", join(paths.root, "hop"));
      await writeFile(
        backlink,
        `../../../../${"hop/".repeat(40)}linked/.git\n`,
      );
      await symlink(admin, metadata);
      await mkdir(raw);
      await symlink(admin, Buffer.concat([raw, Buffer.from("/link")]));
      await writeFile(gitfile, "gitdir: \xff/link\n", "latin1");
    } else {
      await writeFile(gitfile, `gitdir: ${metadata}\n`);
    }
    await writeFile(
      paths.input,
      `id,repository,revision\nfirst,${first.path},${first.revision}\nsecond,${join(second.path, ".git")},${second.revision}\nlinked,alias,${second.revision}\n`,
    );
    const shimDirectories = [first.path, second.path, linked].map((root) =>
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
      // The fully specified first source takes precedence over this sibling.
      const { path: operatorBin } = await repository(paths.root, "first.git");
      // Git skips this shared storage because the alias has an invalid HEAD.
      await writeFile(
        join(alias.path, ".git", "commondir"),
        join(operatorBin, ".git"),
      );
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
      expect(summary).toMatchObject({ completed: 3, failed: 0 });
    } finally {
      process.chdir(previousDirectory);
    }
  });

  isolatedTest("fetch isolates Git variables and credentials", async () => {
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
      "OPENAI_API_KEY",
      "GH_TOKEN",
      "AWS_SESSION_TOKEN",
    ];
    for (const name of repositoryVariables) {
      process.env[name] = join(paths.root, "missing-" + name);
    }
    process.env["GIT_TRACE2_EVENT"] = trace;
    process.env["GIT_TRACE2_ENV_VARS"] = repositoryVariables.join(",");
    process.env["GIT_TRACE2_CONFIG_PARAMS"] = "core.fsmonitor";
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
    for (const stage of ["fetch", "checkout"]) {
      const cmd = traceEvents.find(
        ({ event, name }) => event === "cmd_name" && name === stage,
      );
      const settings = params.filter(({ sid }) => sid === cmd.sid);
      expect(settings).toContainEqual(
        expect.objectContaining({
          param: "core.fsmonitor",
          value: "false",
        }),
      );
    }
  });

  isolatedTest(
    "bulk fetch credentials follow the rewritten HTTPS authority",
    async () => {
      const host = "github.example.test";
      const codeCommit = "git-codecommit.us-east-1.amazonaws.com";
      const aws = [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
      ];
      const github = ["GH_TOKEN", "GITHUB_ENTERPRISE_TOKEN"];
      const keys = [
        ...aws,
        ...github,
        "CODEX_API_KEY",
        "AWS_BEARER_TOKEN_BEDROCK",
      ];
      for (const key of keys) process.env[key] = `synthetic-${key}`;
      // Let Git reject the fetch before connecting, including after a rewrite.
      process.env["GIT_ALLOW_PROTOCOL"] = "";
      process.env["GIT_TRACE2_ENV_VARS"] = keys.join(",");
      const param = `credential.https://${host}.helper`;
      process.env["GIT_TRACE2_CONFIG_PARAMS"] = "credential.*,http.*";
      process.env["GIT_CONFIG_COUNT"] = "3";
      process.env["GIT_CONFIG_VALUE_0"] = `git@${host}:`;
      process.env["GIT_CONFIG_VALUE_1"] = "true";
      process.env["GIT_CONFIG_KEY_2"] = "http.followRedirects";
      process.env["GIT_CONFIG_VALUE_2"] = "true";
      for (const [destination, allowed, transport = "https"] of [
        [codeCommit, aws],
        [
          "vpce-example.git-codecommit-fips.us-east-1.vpce.amazonaws.com:443",
          aws,
        ],
        [host, github],
        [host, [], "ssh"],
        [`${host}.example.test`, []],
        [`${codeCommit}.example.test`, []],
        [`${codeCommit}:8443`, []],
      ] as const) {
        const paths = await fixture();
        const trace = join(paths.root, "git-events.jsonl");
        process.env["GIT_TRACE2_EVENT"] = trace;
        process.env["GIT_CONFIG_KEY_0"] =
          `url.${transport}://${destination}/.insteadOf`;
        const source = `${transport}://${destination}/sample=repo.git`;
        process.env["GIT_CONFIG_KEY_1"] = `http.${source}.followRedirects`;
        await writeFile(
          paths.input,
          `id,repository,revision\nrepo,git@${host}:sample=repo.git,${"a".repeat(40)}\n`,
        );
        const summary = await runMultiscan(
          options(paths, client(completeRun), {
            githubHost: host,
            maxAttempts: 1,
          }),
        );
        expect(await results(summary.resultsPath)).toMatchObject([
          {
            status: "failed",
            error: expect.stringContaining(
              `transport '${transport}' not allowed`,
            ),
          },
        ]);
        const events = await readJsonLines(trace);
        const fetch = events.find(
          ({ event, name }) => event === "cmd_name" && name === "fetch",
        );
        const settings = events.filter(
          ({ sid, event }) => sid === fetch.sid && event === "def_param",
        );
        for (const key of keys) {
          const received = events.filter(
            ({ event, value }) =>
              event === "def_param" && value === process.env[key],
          );
          expect(received.map(({ sid }) => sid)).toEqual(
            allowed.some((name) => name === key) ? [fetch.sid] : [],
          );
        }
        expect(
          settings
            .filter(({ param: key }) => key === param)
            .map(({ value }) => value),
        ).toEqual(allowed === github ? ["", "!gh auth git-credential"] : []);
        for (const key of [
          "http.followredirects",
          `http.${source}.followredirects`,
        ]) {
          expect(
            settings.filter(({ param }) => param === key).at(-1)?.value,
          ).toBe(allowed.length ? "false" : "true");
        }
      }
    },
  );

  isolatedTest("CSV checkout honors the configured GitHub host", async () => {
    const host = "github.example.test";
    process.env["GH_TOKEN"] = "synthetic-csv-token";
    process.env["GIT_ALLOW_PROTOCOL"] = "";
    process.env["GIT_TRACE2_ENV_VARS"] = "GH_TOKEN";
    for (const name of ["Gh_Host", "Codex_Security_Git_Host"]) {
      delete process.env["GH_HOST"];
      delete process.env["CODEX_SECURITY_GIT_HOST"];
      process.env[process.platform === "win32" ? name : name.toUpperCase()] =
        host;
      const paths = await fixture();
      const trace = join(paths.root, "git-events.jsonl");
      process.env["GIT_TRACE2_EVENT"] = trace;
      await writeFile(
        paths.input,
        [
          "id,repository,revision",
          `enterprise,https://${host}/repo.git,${"a".repeat(40)}`,
          `cloud,https://github.com/repo.git,${"a".repeat(40)}`,
        ].join("\n"),
      );
      const summary = await runMultiscan(
        options(paths, client(completeRun), { maxAttempts: 1, workers: 1 }),
      );
      expect(summary.failed).toBe(2);
      const events = await readJsonLines(trace);
      const fetches = events.filter(
        ({ event, name }) => event === "cmd_name" && name === "fetch",
      );
      expect(fetches).toHaveLength(2);
      expect(
        events
          .filter(
            ({ event, value }) =>
              event === "def_param" && value === "synthetic-csv-token",
          )
          .map(({ sid }) => sid),
      ).toEqual([fetches[0]?.sid]);
    }
  });

  isolatedTest(
    "bulk checkout accepts SSH rewrites and rejects other transports",
    async () => {
      const paths = await fixture();
      const ssh = [
        "git.example.test:org/repo.git",
        "git@[2001:db8::1]:org/repo.git",
        "git+ssh://git.example.test/org/repo.git",
        "ssh+git://git.example.test/org/repo.git",
        ...(process.platform === "win32"
          ? []
          : ["g:team/repo.git", "g:/srv/git/repo.git"]),
      ];
      const blocked = [
        "ext::test",
        "12::test",
        "C:\\source\\repo",
        ...(process.platform === "win32" ? ["Q:relative"] : []),
        "\\\\server\\share@host:repo",
        "relative/repo",
      ];
      const destinations = [...ssh, ...blocked];
      const direct = [
        "DOMAIN\\scanner@git.example.test:org/repo.git",
        "scanner@domain@git.example.test:org/repo.git",
      ];
      const revision = "a".repeat(40);
      process.env["GIT_ALLOW_PROTOCOL"] = "";
      process.env["GIT_CONFIG_COUNT"] = String(destinations.length);
      const rows = destinations.map((destination, index) => {
        const remote = `https://rewrite.example.test/repo-${index}.git`;
        process.env[`GIT_CONFIG_KEY_${index}`] = `url.${destination}.insteadOf`;
        process.env[`GIT_CONFIG_VALUE_${index}`] = remote;
        return `rewrite-${index},${remote},${revision}`;
      });
      for (const [index, remote] of direct.entries())
        rows.push(`direct-${index},${remote},${revision}`);
      await writeFile(
        paths.input,
        ["id,repository,revision", ...rows].join("\n"),
      );
      const summary = await runMultiscan(
        options(paths, client(completeRun), { maxAttempts: 1, workers: 1 }),
      );
      const sshError = "transport 'ssh' not allowed";
      expect(await results(summary.resultsPath)).toMatchObject(
        [
          ...ssh.map(() => sshError),
          ...blocked.map(() => "must resolve to HTTPS or SSH"),
          ...direct.map(() => sshError),
        ].map((error) => ({
          status: "failed",
          error: expect.stringContaining(error),
        })),
      );
    },
  );

  isolatedTest(
    "a Git rewrite cannot substitute an unselected local checkout",
    async () => {
      const { paths, source } = await repositoryFixture("selected");
      const remote = "https://mirror.example.test/sample";
      await writeFile(
        paths.input,
        `id,repository,revision\nrepo,${remote},${source.revision}\n`,
      );
      process.env["GIT_CONFIG_COUNT"] = "1";
      process.env["GIT_CONFIG_KEY_0"] = `url.${source.path}.insteadOf`;
      process.env["GIT_CONFIG_VALUE_0"] = remote;
      const summary = await runMultiscan(
        options(paths, client(completeRun), { maxAttempts: 1 }),
      );
      expect(await results(summary.resultsPath)).toMatchObject([
        {
          status: "failed",
          error: expect.stringContaining("must resolve to HTTPS or SSH"),
        },
      ]);
    },
  );

  isolatedTest("local paths keep their decomposed accents", async () => {
    const { paths, source } = await repositoryFixture("Mu\u0308ller", "local");
    // This rule names another spelling, so neither Git command may apply it.
    process.env["GIT_CONFIG_COUNT"] = "1";
    process.env["GIT_CONFIG_KEY_0"] = `url.${paths.root}/other.insteadOf`;
    process.env["GIT_CONFIG_VALUE_0"] = source.path.normalize("NFC");
    const summary = await runMultiscan(
      options(paths, client(completeRun), { maxAttempts: 1 }),
    );
    expect(await results(summary.resultsPath)).toMatchObject([
      { status: "completed" },
    ]);
  });

  isolatedTest(
    "remote URLs still use rewrites for composed accents",
    async () => {
      const { paths, source } = await repositoryFixture("selected");
      const remote = "https://mirror.example.test/Mu\u0308ller";
      await writeFile(
        paths.input,
        `id,repository,revision\nrepo,${remote},${source.revision}\n`,
      );
      process.env["GIT_ALLOW_PROTOCOL"] = "";
      process.env["GIT_CONFIG_COUNT"] = "1";
      process.env["GIT_CONFIG_KEY_0"] = `url.${source.path}.insteadOf`;
      process.env["GIT_CONFIG_VALUE_0"] = remote.normalize("NFC");
      const summary = await runMultiscan(
        options(paths, client(completeRun), { maxAttempts: 1 }),
      );
      // Only Git for macOS composes the URL, so only there the rule matches.
      const error =
        process.platform === "darwin"
          ? "must resolve to HTTPS or SSH"
          : "transport 'https' not allowed";
      expect(await results(summary.resultsPath)).toMatchObject([
        { status: "failed", error: expect.stringContaining(error) },
      ]);
    },
  );

  isolatedTest("a Git rewrite retains a trailing carriage return", async () => {
    const { paths, source } = await repositoryFixture("selected");
    process.env["GIT_CONFIG_COUNT"] = "1";
    process.env["GIT_CONFIG_KEY_0"] = `url.${source.path}\r.insteadOf`;
    process.env["GIT_CONFIG_VALUE_0"] = source.path;
    const summary = await runMultiscan(
      options(paths, client(completeRun), { maxAttempts: 1 }),
    );
    expect(await results(summary.resultsPath)).toMatchObject([
      {
        status: "failed",
        error: expect.stringContaining("redirected the selected local"),
      },
    ]);
  });

  const invalidRewrite =
    "a non-UTF-8 Git rewrite cannot substitute an unselected local checkout";
  testPosix(invalidRewrite, async () => {
    if (runTestInSubprocess(import.meta.path, invalidRewrite)) return;
    const { paths, source } = await repositoryFixture("repo-\uFFFD");
    const unselected = await repository(paths.root, "unselected");
    const prefix = join(paths.root, "repo-");
    const raw = Buffer.concat([Buffer.from(prefix), Buffer.of(0xff)]);
    // Linux also exercises a real checkout at the byte-distinct path.
    if (process.platform === "linux") await rename(unselected.path, raw);
    const config = join(paths.root, "gitconfig");
    // Place the raw byte before the escaped path's closing quote.
    await writeFile(
      config,
      Buffer.concat([
        Buffer.from(`[url ${JSON.stringify(prefix).slice(0, -1)}`),
        Buffer.of(0xff),
        Buffer.from(`"]\n\tinsteadOf = ${JSON.stringify(source.path)}\n`),
      ]),
    );
    process.env["GIT_CONFIG_GLOBAL"] = config;
    const trace = join(paths.root, "git-events.jsonl");
    process.env["GIT_TRACE2_EVENT"] = trace;
    await writeFile(
      paths.input,
      `id,repository,revision\nrepo,${source.path},${unselected.revision}\n`,
    );

    const scans = mock(completeRun);
    const summary = await runMultiscan(
      options(paths, client(scans), { maxAttempts: 1 }),
    );
    expect(await results(summary.resultsPath)).toMatchObject([
      {
        status: "failed",
        error: expect.stringContaining("valid UTF-8"),
      },
    ]);
    expect(scans).not.toHaveBeenCalled();
    expect(await readJsonLines(trace)).not.toContainEqual(
      expect.objectContaining({ event: "cmd_name", name: "fetch" }),
    );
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
    ).rejects.toThrow(/symbolic links|not a directory/u);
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
    await expect(
      runMultiscan({ ...configured, recoverScan: async () => undefined }),
    ).rejects.toThrow("symbolic links");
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
      expect((await lstat(directory)).mode & 0o077).toBe(0);
      await chmod(directory, 0o755);
      await expect(runMultiscan(options(paths, security))).rejects.toThrow(
        "must not be accessible to other users",
      );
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

isolatedTest("pins the Git object format over client defaults", async () => {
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

test("recovery advances past an ordinary retry interrupted during checkout allocation", async () => {
  const id = "retry-interruption";
  const { paths } = await repositoryFixture(id);
  const { resultsPath: ledger } = await runMultiscan(
    options(paths, client(rejecting("Initial interrupted scan")), {
      maxAttempts: 1,
    }),
  );
  const before = await readFile(ledger);
  const attemptRoot = join(paths.output, "recovery-checkouts", id, "attempt-2");
  const checkout = join(attemptRoot, id);
  const marker = join(checkout, "retained.txt");
  const originalMkdir = filesystem.mkdir;
  const runs = mock(completeRun);
  const configured = options(paths, client(runs), { maxAttempts: 1 });
  const create = spyOn(filesystem, "mkdir").mockImplementation((async (
    ...args: Parameters<typeof filesystem.mkdir>
  ) => {
    const result = await originalMkdir(...args);
    if (String(args[0]) === checkout) {
      await writeFile(marker, "Retained interrupted checkout.\n");
      throw new Error("Synthetic interruption before Git checkout");
    }
    return result;
  }) as typeof filesystem.mkdir);
  try {
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 0,
      failed: 1,
    });
  } finally {
    create.mockRestore();
  }
  expect((await results(ledger)).at(-1)).toMatchObject({
    attempt: 2,
    error: "Synthetic interruption before Git checkout",
  });
  expect(runs).toHaveBeenCalledTimes(0);
  // A killed process retains its checkout but cannot append its receipt.
  await writeFile(ledger, before);
  const { dev, ino } = await lstat(attemptRoot, { bigint: true });
  expect(
    await runMultiscan({
      ...configured,
      recoverScan: async () => undefined,
    }),
  ).toMatchObject({ completed: 1, failed: 0 });
  expect(runs).toHaveBeenCalledTimes(1);
  expect((await results(ledger)).at(-1)).toMatchObject({
    attempt: 3,
    status: "completed",
  });
  expect(await lstat(attemptRoot, { bigint: true })).toMatchObject({
    dev,
    ino,
  });
  expect(await readFile(marker, "utf8")).toBe(
    "Retained interrupted checkout.\n",
  );
});

test.each([false, true])(
  "a forged cleanup kind preserves retained work (recovered=%p)",
  async (recover) => {
    const { paths } = await repositoryFixture("cleanup-kind", "done");
    const scans = mock<SecurityClient["run"]>(completeRun);
    const configured = options(paths, client(scans), { maxAttempts: 1 });
    if (recover) {
      scans.mockRejectedValueOnce(new Error("Interrupted"));
      expect((await runMultiscan(configured)).failed).toBe(1);
    }
    const { resultsPath } = await runMultiscan(
      recover
        ? { ...configured, recoverScan: async () => undefined }
        : configured,
    );
    const receipts = await results(resultsPath);
    const receipt = receipts.at(-1)!;
    expect(receipt["status"]).toBe("completed");
    receipt["cleanupPending"] = recover ? "checkout" : "recovery-checkout";
    await writeFile(resultsPath, jsonLines(receipts) + "\n");
    const other = recover
      ? join(paths.output, "checkouts", "done")
      : join(
          paths.output,
          "recovery-checkouts",
          "done",
          `attempt-${receipt["attempt"]}`,
          "done",
        );
    await mkdir(other, { recursive: true, mode: 0o700 });
    const retained = join(other, "retained.txt");
    await writeFile(retained, "Keep this work.");
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 1,
      failed: 0,
    });
    expect(await readFile(retained, "utf8")).toBe("Keep this work.");
  },
);
