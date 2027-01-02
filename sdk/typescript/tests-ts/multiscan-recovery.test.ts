import { runTestInSubprocess } from "./support/test-subprocess.js";
import { workflowDigest } from "../src/finding-workflow.js";
import type { ScanResult } from "../src/result.js";
import * as artifactExport from "../src/artifact-export.js";
import { zipSync } from "fflate";
import { fileURLToPath } from "node:url";
import { expectCliExit } from "./support/cli-expect.js";
import { setFindingIdentity } from "./support/finding-identity.js";
import {
  readJson,
  writeJson,
  jsonLines,
  writeCompactJson,
} from "./support/json.js";
import {
  access,
  appendFile,
  cp,
  link,
  symlink,
  lstat,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import type { CoverageDocument } from "../src/models.js";
import { Database } from "bun:sqlite";
import { resolving } from "./support/promises.js";
import commonJsFilesystem, * as filesystem from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import { CodexSecurity } from "../src/api.js";
import { snykSarif } from "./support/snyk-import-fixtures.js";
import { BATCH_COST_EXHAUSTED } from "../src/batch-cost.js";
import type { JsonObject } from "../src/config.js";
import { loadContract } from "../src/contract.js";
import * as contracts from "../src/contract.js";
import { writeThreatModel } from "../src/artifact-export.js";
import { runMultiscan } from "../src/multiscan.js";
import * as runtime from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { rejecting, throwing } from "./support/errors.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import {
  type SecurityClient,
  type MultiscanOptions,
  createMultiscanFixtures,
  commit,
  git,
  repository,
  writeRepositoryTask,
  customPlugin,
  client,
  results,
} from "./support/multiscan.js";

const {
  cleanup,
  fixture,
  repositoryFixture,
  completedScan,
  completeRun,
  options,
  reseal,
  recordFixtureAuthority,
  recordFixtureRequest,
  fixtureRequests,
} = createMultiscanFixtures();

// Git for Windows can check out a symlink as a plain file. Keep the
// override local to the test process that clones the fixture.
function runWithGitSymlinks(name: string) {
  const count = Number(process.env["GIT_CONFIG_COUNT"] ?? "0");
  return runTestInSubprocess(fileURLToPath(import.meta.url), name, {
    GIT_CONFIG_COUNT: String(count + 1),
    [`GIT_CONFIG_KEY_${count}`]: "core.symlinks",
    [`GIT_CONFIG_VALUE_${count}`]: "true",
  });
}

function testWithGitSymlinks(name: string, run: () => Promise<void>) {
  test(name, async () => {
    if (!runWithGitSymlinks(name)) await run();
  });
}

afterEach(cleanup);

type Paths = Awaited<ReturnType<typeof fixture>>;

function bulkCli(
  paths: Paths,
  run: SecurityClient["run"],
  flags: string[] = [],
  runWorkbench?: ReturnType<typeof dependencies>["runWorkbench"],
) {
  const setup = options(paths, client(run));
  const deps = dependencies({
    currentDirectory: paths.root,
    environment: setup.environment,
  });
  return async (extra: string[] = [], expected = 0) => {
    const { stdout, stderr } = await expectCliExit(
      expected,
      [
        "bulk-scan",
        paths.input,
        "--output-dir",
        paths.output,
        "--json",
        ...flags,
        ...extra,
      ],
      {
        ...deps,
        runWorkbench: runWorkbench ?? deps.runWorkbench,
        createSecurity: (config) => ({
          ...deps.createSecurity(config),
          run: setup.createSecurity(config).run,
        }),
      },
    );
    return { stderr, summary: stdout ? JSON.parse(stdout) : undefined };
  };
}

async function sealed(paths: Paths, overrides: Partial<MultiscanOptions> = {}) {
  const run = mock(completeRun);
  const configured = options(paths, client(run), overrides);
  const initial = await runMultiscan(configured);
  expect(initial.completed).toBe(1);
  const ledger = initial.resultsPath;
  const [receipt] = await results(ledger);
  const scanDir = receipt!["outputDir"] as string;
  return { configured, ledger, receipt, run, scanDir };
}

async function artifactBytes(scanDir: string) {
  return Promise.all(
    ["scan-manifest.json", "findings.json", "coverage.json", "report.md"].map(
      (name) =>
        readFile(join(scanDir, name)).catch((error: NodeJS.ErrnoException) => {
          if (error.code === "ENOENT") return null;
          throw error;
        }),
    ),
  );
}

async function backupFiles(ledger: string) {
  const dir = dirname(ledger);
  const names = await readdir(dir);
  return Promise.all(
    names
      .filter((name) => name.startsWith(basename(ledger) + ".interrupted-"))
      .map((name) => readFile(join(dir, name))),
  );
}

async function expectCleanup(output: string) {
  const files = await readdir(output);
  expect(
    files.filter(
      (name) => name === ".lock" || name.startsWith(".resume-plugin-"),
    ),
  ).toEqual([]);
}

describe("multiscan", () => {
  const cost = {
    model: "gpt-5.6-sol",
    inputTokens: 1250,
    cachedInputTokens: 200,
    cacheWriteInputTokens: 0,
    outputTokens: 30,
    estimatedUsd: 12.5,
  };

  test("reuses a read-only legacy receipt missing cache write counts", async () => {
    const { paths } = await repositoryFixture("project");
    const { configured, ledger, receipt, run } = await sealed(paths);
    const legacy = { ...cost, cacheWriteInputTokens: undefined };
    const bytes = JSON.stringify({ ...receipt, cost: legacy }) + "\n";
    await writeFile(ledger, bytes);
    await filesystem.chmod(ledger, 0o400);
    try {
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        skipped: 1,
        failed: 0,
      });
      expect(await readFile(ledger, "utf8")).toBe(bytes);
      expect(run).toHaveBeenCalledTimes(1);
    } finally {
      await filesystem.chmod(ledger, 0o600);
    }
  });

  test("rejects a linked manifest even before the first receipt", async () => {
    const { paths } = await repositoryFixture("project");
    await mkdir(paths.output);
    await symlink(paths.input, join(paths.output, "manifest.json"));
    await expect(
      runMultiscan(options(paths, client(completeRun))),
    ).rejects.toThrow("manifest.json must be a regular file");
    await expectCleanup(paths.output);
  });

  test("requires the original manifest when results remain", async () => {
    const { paths } = await repositoryFixture("first", "project");
    const { configured, ledger, run } = await sealed(paths);
    const original = await readFile(ledger);
    const manifest = join(paths.output, "manifest.json");
    await rename(manifest, manifest + ".saved");
    const other = await repository(paths.root, "second");
    await writeFile(
      paths.input,
      `id,repository,revision\nproject,${other.path},${other.revision}\n`,
    );

    await expect(runMultiscan(configured)).rejects.toThrow(
      "Restore the original manifest",
    );
    await expect(lstat(manifest)).rejects.toHaveProperty("code", "ENOENT");
    expect(await readFile(ledger)).toEqual(original);
    expect(run).toHaveBeenCalledTimes(1);
    await expectCleanup(paths.output);
  });

  test.each(["hard", "symbolic"])(
    "requires a dedicated ledger for repair (%s link)",
    async (kind) => {
      const { paths } = await repositoryFixture("project");
      const { configured, ledger, run } = await sealed(paths);
      await appendFile(ledger, "unfinished");
      const original = await readFile(ledger);
      const saved = join(paths.output, "saved.jsonl");
      await rename(ledger, saved);
      await (kind === "hard" ? link : symlink)(saved, ledger);

      await expect(runMultiscan(configured)).rejects.toThrow(
        "regular file with a single link",
      );
      expect(await readFile(saved)).toEqual(original);
      expect(run).toHaveBeenCalledTimes(1);
      await expectCleanup(paths.output);
    },
  );

  test("rechecks the ledger before appending a receipt", async () => {
    const { paths } = await repositoryFixture("project");
    const saved = join(paths.output, "saved.jsonl");
    const run: SecurityClient["run"] = async (...args) => {
      await writeFile(saved, "original");
      await link(saved, join(paths.output, "results.jsonl"));
      return completeRun(...args);
    };
    await expect(runMultiscan(options(paths, client(run)))).rejects.toThrow(
      "regular file with a single link",
    );
    expect(await readFile(saved, "utf8")).toBe("original");
    await expectCleanup(paths.output);
  });

  testWithGitSymlinks(
    "keeps aliased checkout until the scoped receipt is durable",
    async () => {
      const { paths, source } = await repositoryFixture("scoped");
      await symlink("src", join(source.path, "alias"), "dir");
      source.revision = commit(source.path);
      await writeRepositoryTask(paths.input, "scoped", source, "alias");
      const ledger = join(paths.output, "results.jsonl");
      const run = mock(completeRun).mockImplementationOnce(async (...args) => {
        const result = await completeRun(...args);
        await mkdir(ledger);
        return result;
      });
      const configured = options(paths, client(run));
      await expect(runMultiscan(configured)).rejects.toThrow();
      await rm(ledger, { recursive: true });
      const checkout = join(paths.output, "checkouts", "scoped");
      await access(join(checkout, "alias"));
      const recoverScan = mock(async (scanDir: string) => ({
        ...(await completedScan(scanDir)),
        alreadyCompleted: true,
      }));
      expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
        completed: 1,
      });
      expect(run).toHaveBeenCalledTimes(1);
      expect(await results(ledger)).toMatchObject([
        { attempt: 1, resolvedPaths: ["src"] },
      ]);
      expect(await runMultiscan(configured)).toMatchObject({ skipped: 1 });
      await expect(lstat(checkout)).rejects.toHaveProperty("code", "ENOENT");
    },
  );

  test("reuses completed scoped output after checkout cleanup partially succeeds", async () => {
    const { paths } = await repositoryFixture(
      "partial-cleanup",
      undefined,
      "src",
    );
    const run = mock(completeRun);
    const configured = options(paths, client(run), { maxAttempts: 1 });
    const checkout = join(paths.output, "checkouts", "partial-cleanup");
    const originalRm = filesystem.rm;
    const removeSpy = spyOn(filesystem, "rm").mockImplementation(
      async (...args) => {
        if (String(args[0]) === checkout) {
          await originalRm(join(checkout, "src"), { recursive: true });
          throw new Error("Another checkout file is busy");
        }
        return originalRm(...args);
      },
    );
    try {
      expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
    } finally {
      removeSpy.mockRestore();
    }
    expect((await lstat(checkout)).isDirectory()).toBe(true);
    await expect(lstat(join(checkout, "src"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    const ledger = join(paths.output, "results.jsonl");
    const before = await readFile(ledger);
    expect(await results(ledger)).toMatchObject([
      { cleanupPending: "checkout" },
    ]);

    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 1,
      failed: 0,
    });
    expect(run).toHaveBeenCalledTimes(1);
    expect(await readFile(ledger)).toEqual(before);
    await expect(lstat(checkout)).rejects.toMatchObject({ code: "ENOENT" });
  });

  test.each([1, 2])(
    "counts rejected billed recovery against %i allowed attempts and the total budget",
    async (maxAttempts) => {
      const { paths, source } = await repositoryFixture("rejected-resume");
      await writeFile(
        paths.input,
        `id,repository,revision,mode\nrejected-resume,${source.path},${source.revision},deep\n`,
      );
      await runMultiscan(
        options(paths, client(rejecting("Interrupted")), { maxAttempts: 1 }),
      );
      const ledger = join(paths.output, "results.jsonl");
      const [receipt] = await results(ledger);
      await mkdir(receipt!["outputDir"] as string, {
        recursive: true,
        mode: 0o700,
      });
      await writeFile(
        ledger,
        JSON.stringify({ ...receipt, resolvedScope: "incorrect" }) + "\n",
      );
      const cost = {
        model: "synthetic-model",
        inputTokens: 1,
        cachedInputTokens: 0,
        cacheWriteInputTokens: 0,
        outputTokens: 1,
        estimatedUsd: maxAttempts === 1 ? 4 : 3,
      };
      const freshLimits: (number | undefined)[] = [];
      const recoveredLimits: (number | undefined)[] = [];
      const summary = await runMultiscan(
        options(
          paths,
          client(async (_checkout, scan = {}) => {
            freshLimits.push(scan.maxCostUsd);
            return completedScan(scan.outputDir!);
          }),
          {
            maxAttempts,
            maxTotalCostUsd: 4,
            recoverScan: async (scanDir, recovery) => {
              recoveredLimits.push(recovery.startResume({}).maxCostUsd);
              return { ...(await completedScan(scanDir)), cost };
            },
          },
        ),
      );
      expect(recoveredLimits).toEqual([4 / maxAttempts]);
      expect(freshLimits).toEqual(maxAttempts === 1 ? [] : [1]);
      expect(summary).toMatchObject({
        completed: maxAttempts === 1 ? 0 : 1,
        failed: maxAttempts === 1 ? 1 : 0,
      });
      expect((await results(ledger))[1]).toMatchObject({
        attempt: 1,
        status: "failed",
        cost,
      });
    },
  );

  test.each([false, true])(
    "reuses a registered request across telemetry changes (legacy digest=%p)",
    async (legacy) => {
      const { paths } = await repositoryFixture("receipt-digest", "repo");
      const run = mock(completeRun);
      const configured = options(paths, client(run));
      const first = await runMultiscan(configured);
      const receipt = (await results(first.resultsPath))[0]!;
      const outputDir = receipt["outputDir"] as string;
      const operationId = receipt["operationId"];
      expect(operationId).toBeString();
      const inputs = { target: "repository", mode: "standard", outputDir };
      const registered = fixtureRequests.get(outputDir)!;
      expect(registered.digest).toBe(
        workflowDigest({ config: {}, options: inputs }),
      );
      if (legacy) {
        registered.digest = workflowDigest({
          config: {},
          options: { ...inputs, telemetryContext: { operationId } },
        });
        await recordFixtureAuthority(outputDir);
      }

      expect(await runMultiscan(configured)).toMatchObject({ skipped: 1 });
      delete receipt["operationId"];
      delete receipt["scanId"];
      await writeFile(first.resultsPath, `${JSON.stringify(receipt)}\n`);
      if (legacy) {
        await expect(runMultiscan(configured)).rejects.toThrow("--recover");
        expect(run).toHaveBeenCalledTimes(1);
        expect(await results(first.resultsPath)).toEqual([receipt]);
        configured.recoverScan = async () => undefined;
      }
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        skipped: legacy ? 0 : 1,
      });
      expect(run).toHaveBeenCalledTimes(legacy ? 2 : 1);
      expect((await results(first.resultsPath)).at(-1)!["attempt"]).toBe(
        legacy ? 2 : 1,
      );
    },
  );

  test("a receipt for a different repository reserves its attempt without sharing its operation", async () => {
    const { paths } = await repositoryFixture("receipt-identity", "repo");
    const first = await runMultiscan(options(paths, client(completeRun)));
    const [receipt] = await results(first.resultsPath);
    const foreign = {
      ...receipt,
      repository: "other-repository",
      operationId: "other-operation",
    };
    const prior = `${JSON.stringify(foreign)}\n`;
    await writeFile(first.resultsPath, prior);
    const manifest = join(
      paths.output,
      "artifacts",
      "repo",
      "attempt-1",
      "scan-manifest.json",
    );
    const original = await readFile(manifest);
    const recoverScan = mock(resolving<undefined, [string]>(undefined));
    const recovered = await runMultiscan(
      options(paths, client(completeRun), { recoverScan }),
    );
    expect(recoverScan).not.toHaveBeenCalled();
    expect(recovered).toMatchObject({ completed: 1, skipped: 0 });
    const latest = (await results(recovered.resultsPath)).at(-1);
    expect(latest).toMatchObject({
      id: "repo",
      attempt: 2,
      status: "completed",
    });
    expect(latest?.["operationId"]).toBeString();
    expect(latest?.["operationId"]).not.toBe(foreign.operationId);
    expect((await readFile(first.resultsPath, "utf8")).startsWith(prior)).toBe(
      true,
    );
    expect(await readFile(manifest)).toEqual(original);
  });

  test("recovers the saved attempt after an ordinary retry stops before starting", async () => {
    const { paths } = await repositoryFixture("blocked-recovery");
    const run = mock(completeRun).mockImplementationOnce(async (...args) => {
      await completeRun(...args);
      throw new Error("Transport stopped after saving the scan.");
    });
    const campaign = options(paths, client(run), { maxAttempts: 1 });
    const { resultsPath } = await runMultiscan(campaign);
    const [saved] = await results(resultsPath);
    const scanDir = saved!["outputDir"] as string;
    await mkdir(join(paths.output, "checkouts", "blocked-recovery"));
    expect(await runMultiscan(campaign)).toMatchObject({ failed: 1 });
    const [original, blocked] = await results(resultsPath);
    expect(original).toMatchObject({ status: "failed", attempt: 1 });
    expect(blocked).toMatchObject({
      status: "failed",
      attempt: 2,
      checkoutOccupied: true,
    });
    await expect(lstat(blocked!["outputDir"] as string)).rejects.toMatchObject({
      code: "ENOENT",
    });

    const recoverScan = mock(async (path: string) => ({
      ...(await loadContract(path, { pluginRoot: PLUGIN_ROOT })),
      cost: null,
    }));
    expect(await runMultiscan({ ...campaign, recoverScan })).toMatchObject({
      completed: 1,
      failed: 0,
    });
    expect(recoverScan).toHaveBeenCalledTimes(1);
    expect(recoverScan).toHaveBeenCalledWith(scanDir, expect.any(Object));
    expect(run).toHaveBeenCalledTimes(1);
    expect((await results(resultsPath)).at(-1)).toMatchObject({
      status: "completed",
      attempt: 1,
      outputDir: scanDir,
    });
  });

  test("an occupied checkout blocks a fresh retry until its owner moves it", async () => {
    const { paths } = await repositoryFixture("occupied-retry");
    const run = mock(completeRun);
    const campaign = options(paths, client(run));
    const { resultsPath } = await runMultiscan(campaign);
    const [original] = await results(resultsPath);
    const findings = join(original!["outputDir"] as string, "findings.json");
    await appendFile(findings, "\n");
    const checkout = join(paths.output, "checkouts", "occupied-retry");
    await mkdir(checkout);
    await writeFile(join(checkout, "retained.txt"), "User edits before retry.");

    const exported = spyOn(
      artifactExport,
      "readThreatModelPath",
    ).mockImplementation(
      throwing("Unexpected helper invocation for a blocked checkout."),
    );
    try {
      expect(await runMultiscan(campaign)).toMatchObject({
        completed: 0,
        failed: 1,
      });
      expect(exported).not.toHaveBeenCalled();
    } finally {
      exported.mockRestore();
    }
    expect(run).toHaveBeenCalledTimes(1);
    expect(await results(resultsPath)).toMatchObject([
      original,
      {
        status: "failed",
        attempt: 2,
        checkoutOccupied: true,
        error: `Bulk checkout is already occupied: ${checkout}. Retry with --recover to use a fresh checkout, or inspect and move the retained checkout before an ordinary retry.`,
      },
    ]);
    const moved = join(paths.root, "retained-checkout");
    await rename(checkout, moved);
    // Ordinary retries also accept an already prepared empty output directory.
    await mkdir(join(paths.output, "artifacts", "occupied-retry", "attempt-3"));
    expect(await runMultiscan(campaign)).toMatchObject({
      completed: 1,
      failed: 0,
    });
    expect(await readFile(join(moved, "retained.txt"), "utf8")).toBe(
      "User edits before retry.",
    );
    expect(run).toHaveBeenCalledTimes(2);
  });

  test.each([
    ["recorded", false, 2, false],
    ["orphan", false, 2, false],
    ["orphan", true, 1, false],
    ["recorded", false, 2, true],
  ] as const)(
    "recovers %s output with a missing report when the callback writes it=%p (attempt %i, already completed=%p)",
    async (history, writesReport, attempt, alreadyCompleted) => {
      const { paths } = await repositoryFixture("missing-report");
      const run = mock(completeRun);
      const campaign = options(paths, client(run), {
        maxAttempts: alreadyCompleted ? 1 : 2,
      });
      const { resultsPath } = await runMultiscan(campaign);
      const [receipt] = await results(resultsPath);
      const report = join(receipt!["outputDir"] as string, "report.md");
      await rm(report);
      if (history === "orphan") await writeFile(resultsPath, "");
      const recoverScan = mock(async (scanDir: string) => {
        if (writesReport) await writeFile(report, "# Recovered report\n");
        return {
          ...(await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT })),
          cost: null,
          alreadyCompleted,
        };
      });
      const resume = () => runMultiscan({ ...campaign, recoverScan });

      expect(await resume()).toMatchObject({ completed: 1, failed: 0 });
      const receipts = await results(resultsPath);
      const last = receipts.at(-1)!;
      expect(
        receipts.map(({ status, attempt }) => ({ status, attempt })),
      ).toEqual([
        ...(history === "recorded"
          ? [{ status: "completed", attempt: 1 }]
          : []),
        ...(history === "recorded" || writesReport || alreadyCompleted
          ? []
          : [{ status: "failed", attempt: 1 }]),
        { status: "completed", attempt },
      ]);
      expect(
        (await lstat(join(last["outputDir"] as string, "report.md"))).isFile(),
      ).toBe(true);
      expect(await resume()).toMatchObject({
        completed: 1,
        failed: 0,
        skipped: 1,
      });
      expect(await results(resultsPath)).toEqual(receipts);
      expect(recoverScan).toHaveBeenCalledTimes(history === "recorded" ? 0 : 1);
      expect(run).toHaveBeenCalledTimes(attempt);
    },
  );

  test("a damaged completion still requires authorization when registration is missing", async () => {
    const { paths } = await repositoryFixture("unregistered");
    const { configured, ledger, run, scanDir } = await sealed(paths);
    const original = await readFile(ledger);
    await rm(join(scanDir, "scan-manifest.json"));
    const moved = {
      ...configured,
      environment: {
        ...configured.environment,
        CODEX_SECURITY_STATE_DIR: join(paths.root, "empty-state"),
      },
    };
    await expect(runMultiscan(moved)).rejects.toThrow("--recover");
    expect(run).toHaveBeenCalledTimes(1);
    expect(await readFile(ledger)).toEqual(original);
  });

  test.each([
    "fresh",
    "stale registration",
    "alias",
    "missing knowledge",
  ] as const)("a moved campaign requires --recover (%s)", async (scenario) => {
    const { paths, source } = await repositoryFixture("one");
    await appendFile(paths.input, `two,${source.path},${source.revision}\n`);
    const run = mock(completeRun);
    const document = join(paths.root, "context.md");
    const flags =
      scenario === "missing knowledge" ? ["--knowledge-base", document] : [];
    if (flags.length) await writeFile(document, "Original");
    const parent = join(paths.root, "old");
    paths.output = join(parent, "results");
    const { summary } = await bulkCli(paths, run, flags)();
    expect(summary.completed).toBe(2);
    const destination = join(paths.root, "new");
    const moved = { ...paths, output: join(destination, "results") };
    if (scenario === "stale registration" || scenario === "alias") {
      expect((await bulkCli(moved, run)()).summary.completed).toBe(2);
      await rename(destination, join(paths.root, "previous"));
    }
    const tail = '{"id":"two"';
    await appendFile(summary.resultsPath, tail);
    const original = await readFile(summary.resultsPath);
    await rename(parent, destination);
    if (scenario === "alias") await symlink(destination, parent, "junction");
    const resume = bulkCli(scenario === "alias" ? paths : moved, run, flags);
    if (flags.length) await rm(document);
    run.mockClear();

    expect((await resume([], 2)).stderr).toContain("--recover");
    expect(run).not.toHaveBeenCalled();
    const ledger = join(moved.output, "results.jsonl");
    expect(await readFile(ledger)).toEqual(original);
    if (flags.length) await writeFile(document, "Original");
    expect((await resume(["--recover"])).summary.completed).toBe(2);
    expect(await backupFiles(ledger)).toEqual([Buffer.from(tail)]);
    expect((await resume()).summary.skipped).toBe(2);
    expect(run).toHaveBeenCalledTimes(2);
  });

  test("rescans corrupt, modified, and mismatched sealed repository artifacts", async () => {
    const { paths } = await repositoryFixture("resume-integrity");
    const {
      configured,
      ledger,
      run,
      receipt: firstReceipt,
    } = await sealed(paths);
    const foreignPaths = await fixture();
    await cp(paths.input, foreignPaths.input);
    const { receipt: foreignReceipt, scanDir: donor } =
      await sealed(foreignPaths);
    expect(foreignReceipt!["targetId"]).not.toBe(firstReceipt!["targetId"]);

    const modify = async (
      outputDir: string,
      name: string,
      update: (
        document: Record<string, unknown> & {
          scan?: ScanResult["manifest"]["scan"];
        },
      ) => void,
    ): Promise<void> => {
      const path = join(outputDir, name);
      const document = JSON.parse(await readFile(path, "utf8")) as Record<
        string,
        unknown
      > & { scan?: ScanResult["manifest"]["scan"] };
      update(document);
      await writeFile(path, `${JSON.stringify(document, null, 2)}\n`);
      await reseal(outputDir);
    };
    await modify(
      firstReceipt!["outputDir"] as string,
      "scan-manifest.json",
      (manifest) => {
        manifest.scan!.producer.version = "0.0.1";
      },
    );
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 1,
    });
    const corruptions: Array<(outputDir: string) => Promise<void>> = [
      ...(["failed", "canceled", "interrupted"] as const).map(
        (status) => async (outputDir: string) => {
          await modify(outputDir, "scan-manifest.json", (manifest) => {
            manifest.scan!.status = status;
          });
          await loadContract(outputDir, { pluginRoot: PLUGIN_ROOT });
        },
      ),
      async (outputDir) => {
        await writeFile(
          join(outputDir, "scan-manifest.json"),
          "{broken json\n",
        );
      },
      async (outputDir) => {
        await writeFile(join(outputDir, "findings.json"), "{}\n");
        await reseal(outputDir);
      },
      async (outputDir) => {
        await appendFile(join(outputDir, "coverage.json"), "\n");
      },
      (outputDir) =>
        modify(outputDir, "scan-manifest.json", (manifest) => {
          manifest.scan!.target.revision = "0".repeat(40);
        }),
      (outputDir) =>
        modify(outputDir, "scan-manifest.json", (manifest) => {
          manifest.scan!.target.displayName = "another-repository";
        }),
      ...["bundle", "receipt", "both"].map(
        (swap) => async (outputDir: string) => {
          if (swap !== "receipt")
            await cp(donor, outputDir, { recursive: true });
          if (swap !== "bundle") {
            const receipts = await results(ledger);
            receipts.at(-1)!["targetId"] = foreignReceipt!["targetId"];
            await writeFile(ledger, jsonLines(receipts) + "\n");
          }
          const contract = await loadContract(outputDir, {
            pluginRoot: PLUGIN_ROOT,
          });
          if (swap !== "receipt")
            expect(contract.manifest.scan.target.targetId).toBe(
              foreignReceipt!["targetId"] as string,
            );
        },
      ),
      async (outputDir) => {
        await modify(outputDir, "scan-manifest.json", (manifest) => {
          manifest.scan!.producer.name = "another-security-plugin";
        });
        await loadContract(outputDir, { pluginRoot: PLUGIN_ROOT });
      },
      (outputDir) =>
        modify(outputDir, "scan-manifest.json", (manifest) => {
          manifest.scan!.target.kind = "directory_snapshot";
          manifest.scan!.target.snapshotDigest = `codex-security-snapshot/v1:sha256:${"0".repeat(64)}`;
        }),
      (outputDir) =>
        modify(outputDir, "scan-manifest.json", (manifest) => {
          manifest.scan!.target.snapshotDigest = `codex-security-snapshot/v1:sha256:${"0".repeat(64)}`;
        }),
      (outputDir) =>
        modify(outputDir, "coverage.json", (coverage) => {
          coverage["mode"] = "deep_repository";
        }),
      async (outputDir) => {
        await modify(outputDir, "scan-manifest.json", (manifest) => {
          manifest.scan!.scope.includePaths = ["another-scope"];
        });
        await modify(outputDir, "coverage.json", (coverage) => {
          coverage["includePaths"] = ["another-scope"];
        });
      },
      async (outputDir) => {
        await modify(outputDir, "scan-manifest.json", (manifest) => {
          manifest.scan!.scope.excludePaths = ["src"];
        });
        await modify(outputDir, "coverage.json", (coverage) => {
          coverage["excludePaths"] = ["src"];
        });
        await loadContract(outputDir, { pluginRoot: PLUGIN_ROOT });
      },
    ];

    for (const corrupt of corruptions) {
      const previous = join(
        paths.output,
        "artifacts",
        "resume-integrity",
        `attempt-${run.mock.calls.length}`,
      );
      await corrupt(previous);
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        failed: 0,
        skipped: 0,
      });
      await access(previous);
    }

    expect(run).toHaveBeenCalledTimes(corruptions.length + 1);
    expect(await results(ledger)).toHaveLength(corruptions.length + 1);
  });

  test.each([
    "forged campaign target identity",
    "forged resolved repository scope",
    "forged lexical symlink scope",
    "forged worktree snapshot digest",
    "unsealed canonical findings",
    "unsealed canonical coverage",
    "duplicate coverage surface identities",
    "duplicate finding identities",
    "reversed finding line range",
    "duplicate evidence identifiers",
  ] as const)("checks sealed artifacts with %s", async (corruption) => {
    if (
      corruption === "forged lexical symlink scope" &&
      runWithGitSymlinks(`checks sealed artifacts with ${corruption}`)
    )
      return;
    const paths = await fixture();
    const source = await repository(paths.root, "sealed-resume-integrity");
    let scope: string | undefined;
    if (corruption === "forged lexical symlink scope") {
      scope = "alias";
      await symlink("src", join(source.path, scope), "dir");
      source.revision = commit(source.path);
    } else if (corruption === "forged resolved repository scope") scope = "src";
    await writeRepositoryTask(paths.input, "sealed-resume", source, scope);
    let pluginRoot = PLUGIN_ROOT;
    if (
      corruption === "unsealed canonical findings" ||
      corruption === "unsealed canonical coverage"
    ) {
      pluginRoot = join(paths.root, "custom-plugin");
      await mkdir(pluginRoot);
      await cp(
        join(PLUGIN_ROOT, ".codex-plugin"),
        join(pluginRoot, ".codex-plugin"),
        { recursive: true },
      );
      await cp(join(PLUGIN_ROOT, "schemas"), join(pluginRoot, "schemas"), {
        recursive: true,
      });
      const schemaPath = join(
        pluginRoot,
        "schemas",
        "scan-manifest.schema.json",
      );
      const schema = JSON.parse(await readFile(schemaPath, "utf8")) as {
        properties?: { scan?: { allOf?: unknown } };
      };
      delete schema.properties?.scan?.allOf;
      await writeFile(schemaPath, `${JSON.stringify(schema, null, 2)}\n`);
    }
    const {
      configured,
      receipt,
      ledger,
      run,
      scanDir: outputDir,
    } = await sealed(
      paths,
      pluginRoot === PLUGIN_ROOT ? {} : { config: { pluginPath: pluginRoot } },
    );
    const manifestPath = join(outputDir, "scan-manifest.json");
    const manifest = await readJson<ScanResult["manifest"]>(manifestPath);
    if (corruption === "forged campaign target identity") {
      // Keep the registered scan ID and seal valid so the target check is decisive.
      const targetId = `target_sha256_${"0".repeat(64)}`;
      manifest.scan.target.targetId = targetId;
      receipt!["targetId"] = targetId;
      const path = join(outputDir, "findings.json");
      const findings = await readJson<ScanResult["findings"]>(path);
      for (const finding of findings.findings)
        setFindingIdentity(manifest.scan, finding);
      await writeJson(path, findings);
      await writeFile(ledger, jsonLines([receipt]) + "\n");
    } else if (
      corruption === "forged resolved repository scope" ||
      corruption === "forged lexical symlink scope"
    ) {
      const forgedScope =
        corruption === "forged lexical symlink scope" ? "alias" : ".";
      manifest.scan.scope.includePaths = [forgedScope];
      const coveragePath = join(outputDir, "coverage.json");
      const coverage = await readJson<CoverageDocument>(coveragePath);
      coverage.includePaths = [forgedScope];
      await writeJson(coveragePath, coverage);
      receipt!["resolvedScope"] = forgedScope;
      receipt!["resolvedPaths"] = [forgedScope];
      await writeFile(ledger, jsonLines([receipt]) + "\n");
    } else if (corruption === "forged worktree snapshot digest") {
      const forgedDigest = `codex-security-snapshot/v1:sha256:${"0".repeat(64)}`;
      manifest.scan.target.kind = "git_worktree";
      manifest.scan.target.snapshotDigest = forgedDigest;
      receipt!["snapshotDigest"] = forgedDigest;
      await writeFile(ledger, jsonLines([receipt]) + "\n");
    } else if (
      corruption === "duplicate finding identities" ||
      corruption === "reversed finding line range" ||
      corruption === "duplicate evidence identifiers"
    ) {
      const findingsPath = join(outputDir, "findings.json");
      const findings = await readJson<ScanResult["findings"]>(findingsPath);
      const finding = findings.findings[0]!;
      if (corruption === "duplicate finding identities") {
        findings.findings.push(structuredClone(finding));
      } else if (corruption === "reversed finding line range") {
        finding.locations[0]!.endLine = finding.locations[0]!.startLine - 1;
      } else {
        const evidence = {
          id: "source-evidence",
          label: "Source evidence",
          path: "src/extract.py",
          startLine: 41,
          endLine: 44,
          code: "extract()",
          explanation: "Source evidence",
        };
        finding.codeEvidence = [evidence, structuredClone(evidence)];
      }
      await writeJson(findingsPath, findings);
    } else if (corruption === "duplicate coverage surface identities") {
      const coveragePath = join(outputDir, "coverage.json");
      const coverage = await readJson<CoverageDocument>(coveragePath);
      coverage.surfaces.push(structuredClone(coverage.surfaces[0]!));
      await writeJson(coveragePath, coverage);
    }

    if (corruption === "unsealed canonical findings") {
      manifest.scan.artifacts = manifest.scan.artifacts.filter(
        (artifact) => artifact.path !== "findings.json",
      );
    } else if (corruption === "unsealed canonical coverage") {
      manifest.scan.artifacts = manifest.scan.artifacts.filter(
        (artifact) => artifact.path !== "coverage.json",
      );
    }
    manifest.scan.artifacts.push({
      path: "report.md",
      sha256: "0".repeat(64),
      mediaType: "text/markdown",
    });
    await writeJson(manifestPath, manifest);
    await reseal(outputDir);
    if (corruption === "forged campaign target identity")
      await loadContract(outputDir, { pluginRoot });
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      failed: 0,
      skipped: 0,
    });
    expect(run).toHaveBeenCalledTimes(2);
  });

  test("resumes current and legacy sealed scans matching each requested mode and scope", async () => {
    const paths = await fixture();
    const { path, revision } = await repository(paths.root, "project");
    await writeFile(
      paths.input,
      [
        "id,repository,revision,scope,mode",
        `scoped,${path},${revision},src,standard`,
        `trailing-scope,${path},${revision},src/,standard`,
        `root-scope,${path},${revision},./,standard`,
        `deep,${path},${revision},,deep`,
      ].join("\n"),
    );
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    const { resultsPath } = await runMultiscan(configured);
    const rows = await results(resultsPath);
    expect(rows).toMatchObject([
      { id: "scoped", mode: "standard", resolvedScope: "src" },
      { id: "trailing-scope", mode: "standard", resolvedScope: "src" },
      { id: "root-scope", mode: "standard", resolvedScope: "." },
      { id: "deep", mode: "deep" },
    ]);
    const replay = async () => {
      const before = await readFile(resultsPath);
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 4,
        skipped: 4,
      });
      expect(await readFile(resultsPath)).toEqual(before);
    };
    await replay();
    for (const row of rows) {
      delete row["targetId"];
      delete row["resolvedScope"];
    }
    await writeFile(resultsPath, jsonLines(rows) + "\n");
    await replay();
    expect(run).toHaveBeenCalledTimes(4);
  });

  test.each([false, true])(
    "reuses the registered scope when its spelling differs from checkout preflight (interrupted=%p)",
    async (interrupted) => {
      const { paths } = await repositoryFixture(
        "scope-spelling",
        undefined,
        "src",
      );
      const run = mock<SecurityClient["run"]>(async (_checkout, scan = {}) => {
        // Simulate a casefolded mount whose realpath echoes the input name.
        const request = fixtureRequests.get(scan.outputDir!)!;
        request.target = {
          kind: "paths",
          paths: ["SRC"],
        };
        if (interrupted) {
          scan.onScanRegistrationStart?.(request.target.paths);
          await recordFixtureAuthority(scan.outputDir!);
          throw new Error("Interrupted after registration");
        }
        return completedScan(scan.outputDir!);
      });
      const configured = options(paths, client(run), { maxAttempts: 1 });
      const first = await runMultiscan(configured);
      expect(await results(first.resultsPath)).toMatchObject([
        {
          status: interrupted ? "failed" : "completed",
          scope: "src",
          resolvedScope: "SRC",
        },
      ]);
      if (interrupted) {
        const recoverScan = mock(async (scanDir: string) =>
          completedScan(scanDir),
        );
        expect(
          await runMultiscan({ ...configured, recoverScan }),
        ).toMatchObject({ completed: 1, failed: 0 });
        expect(recoverScan).toHaveBeenCalledTimes(1);
      }
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(run).toHaveBeenCalledTimes(1);
    },
  );

  testWithGitSymlinks(
    "resumes a sealed scope reached through an in-repository symlink",
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "symlink-scope");
      await symlink("src", join(source.path, "alias"), "dir");
      source.revision = commit(source.path);
      await writeRepositoryTask(paths.input, "symlink-scope", source, "alias");
      const security = client(mock(completeRun));

      const first = await runMultiscan(options(paths, security));
      expect(await results(first.resultsPath)).toMatchObject([
        { status: "completed", scope: "alias", resolvedScope: "src" },
      ]);
      const checkout = join(paths.output, "checkouts", "symlink-scope");
      await expect(lstat(checkout)).rejects.toMatchObject({ code: "ENOENT" });
      const offline = join(paths.root, "offline-origin");
      await rename(source.path, offline);
      expect(await runMultiscan(options(paths, security))).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(security.run).toHaveBeenCalledTimes(1);

      const [legacy] = await results(first.resultsPath);
      delete legacy!["resolvedScope"];
      delete legacy!["resolvedPaths"];
      await writeFile(first.resultsPath, `${JSON.stringify(legacy)}\n`);
      expect(await runMultiscan(options(paths, security))).toMatchObject({
        completed: 1,
        skipped: 1,
      });

      await rename(offline, source.path);
      const database = new Database(
        join(paths.root, "state", "workbench.sqlite3"),
      );
      try {
        database.run(
          "UPDATE scans SET recipe_json = json_remove(recipe_json, '$.target') WHERE scan_dir = ?",
          [legacy!["outputDir"] as string],
        );
      } finally {
        database.close();
      }
      expect(await runMultiscan(options(paths, security))).toMatchObject({
        completed: 1,
        skipped: 0,
      });
      expect(await runMultiscan(options(paths, security))).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(security.run).toHaveBeenCalledTimes(2);
    },
  );

  test("validates resumed artifacts with a configured plugin archive", async () => {
    const { paths } = await repositoryFixture("custom-plugin", "custom");
    const pluginPath = join(paths.root, "plugin.zip");
    const entries: Record<string, Uint8Array> = {};
    for (const path of [
      ".codex-plugin/plugin.json",
      "schemas/scan-manifest.schema.json",
      "schemas/findings.schema.json",
      "schemas/coverage.schema.json",
    ]) {
      entries[`release/${path}`] = await readFile(join(PLUGIN_ROOT, path));
    }
    await writeFile(pluginPath, zipSync(entries));
    const security = client(mock(completeRun));
    const campaign = options(paths, security, { config: { pluginPath } });

    await runMultiscan(campaign);
    expect(await runMultiscan(campaign)).toMatchObject({
      completed: 1,
      skipped: 1,
    });
    expect(security.run).toHaveBeenCalledTimes(1);
    expect(
      (await readdir(paths.output)).some((name) =>
        name.startsWith(".resume-plugin-"),
      ),
    ).toBe(false);
  });

  test.each(["ordinary", "recovery", "pending cleanup"])(
    "protects a replacement checkout during %s and on resume",
    async (kind) => {
      const { paths, source } = await repositoryFixture("replaced");
      const recovery = kind === "recovery";
      if (recovery)
        await runMultiscan(
          options(paths, client(rejecting("Stopped")), { maxAttempts: 1 }),
        );
      const replace = async (path: string) => {
        const old = join(paths.root, "old");
        await rename(path, old);
        // Resume may find an independent clone. Also exercise a replacement that copied the old marker.
        const replacement = kind === "pending cleanup" ? source.path : old;
        await cp(replacement, path, { recursive: true });
        await writeFile(join(path, "uncommitted"), "New work");
      };
      let checkout = "";
      const run = mock<SecurityClient["run"]>(async (path, scan = {}) => {
        checkout = path;
        if (kind !== "pending cleanup") await replace(path);
        return completedScan(scan.outputDir!);
      });
      const configured = options(paths, client(run));
      let ledger: string;
      {
        const remove = filesystem.rm;
        using _remove = spyOn(filesystem, "rm").mockImplementation(
          async (...args) => {
            if (kind === "pending cleanup" && String(args[0]) === checkout)
              throw new Error("Cannot remove checkout");
            return remove(...args);
          },
        );
        const summary = await runMultiscan({
          ...configured,
          recoverScan: recovery ? async () => undefined : undefined,
        });
        expect(summary.completed).toBe(1);
        ledger = summary.resultsPath;
      }
      if (kind === "pending cleanup") {
        expect((await results(ledger))[0]).toMatchObject({
          cleanupPending: "checkout",
        });
        await replace(checkout);
      }
      const note = join(checkout, "uncommitted");
      expect(await readFile(note, "utf8")).toBe("New work");
      const before = await readFile(ledger);
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(run).toHaveBeenCalledTimes(1);
      expect(await readFile(ledger)).toEqual(before);
      expect(await readFile(note, "utf8")).toBe("New work");
      expect((await lstat(join(checkout, ".git"))).isDirectory()).toBe(true);
    },
  );

  test.each([
    "success",
    "open failure",
    "write failure",
    "sync failure",
    "close failure",
  ])(
    "settles the first receipt before starting a queued append (%s)",
    async (outcome) => {
      const { paths, source } = await repositoryFixture("first");
      await appendFile(
        paths.input,
        "second," + source.path + "," + source.revision + "\n",
      );
      const ledger = join(paths.output, "results.jsonl");
      const failure = new Error(outcome);
      const firstPaused = Promise.withResolvers<void>();
      const secondSerialized = Promise.withResolvers<void>();
      let opens = 0;
      let opensBeforeRelease = 0;
      const hold = async () => {
        firstPaused.resolve();
        await secondSerialized.promise;
        await new Promise((resolve) => setImmediate(resolve));
        opensBeforeRelease = opens;
        if (outcome !== "success") throw failure;
      };
      const open = filesystem.open;
      using _open = spyOn(filesystem, "open").mockImplementation(
        async (...args: Parameters<typeof open>) => {
          const first = String(args[0]) === ledger && ++opens === 1;
          if (first && outcome === "open failure") await hold();
          const file = await open(...args);
          if (first) {
            if (outcome === "write failure") file.writeFile = hold;
            else if (outcome === "sync failure") file.sync = hold;
            else {
              const close = file.close.bind(file);
              file.close = async () => {
                await close();
                await hold();
              };
            }
          }
          return file;
        },
      );
      const closing = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      let closes = 0;
      const security = client(
        async (checkout, scan = {}) => {
          const result = await completedScan(scan.outputDir!);
          if (basename(checkout) === "first") return result;
          await firstPaused.promise;
          // Serialization occurs immediately before enqueueing the receipt.
          return Object.assign(result, {
            cost: {
              ...cost,
              toJSON() {
                secondSerialized.resolve();
                return cost;
              },
            },
          });
        },
        async () => {
          if (++closes === 2) {
            closing.resolve();
            await release.promise;
          }
        },
      );
      const operation = runMultiscan(options(paths, security, { workers: 2 }));
      try {
        await closing.promise;
        expect(opensBeforeRelease).toBe(1);
        await expect(
          runMultiscan(options(paths, client(completeRun))),
        ).rejects.toThrow("supervisor is already running");
        release.resolve();
        if (outcome === "success") {
          expect(await operation).toMatchObject({ completed: 2, failed: 0 });
          expect(await results(ledger)).toMatchObject([
            { id: "first", status: "completed" },
            { id: "second", status: "completed" },
          ]);
        } else {
          await expect(operation).rejects.toBe(failure);
          expect(opens).toBe(1);
          if (outcome === "open failure")
            await expect(lstat(ledger)).rejects.toHaveProperty(
              "code",
              "ENOENT",
            );
          else if (outcome === "write failure")
            expect(await readFile(ledger, "utf8")).toBe("");
          else
            expect(await results(ledger)).toMatchObject([
              { id: "first", status: "completed" },
            ]);
        }
        await expectCleanup(paths.output);
      } finally {
        release.resolve();
        await operation.catch(() => {});
      }
    },
  );

  test.each(["ordinary", "recovery"])(
    "records the current model of a failed %s scan only when it matches the draft",
    async (kind) => {
      const { paths } = await repositoryFixture("repo");
      const settings = { maxAttempts: 1 };
      const recovery = kind === "recovery";
      if (recovery)
        await runMultiscan(
          options(paths, client(rejecting("Stopped")), settings),
        );
      let checkout = "";
      let path = "";
      const security = client(async (repo, scan = {}) => {
        checkout = repo;
        const dir = scan.outputDir!;
        path = join(dir, "threatmodel.md");
        const draft = join(dir, "policy-draft.json");
        const save = (content: string) =>
          writeCompactJson(draft, {
            documentType: "codex-security.policy-draft",
            status: "threat_model_ready",
            threatModel: { format: "markdown", content },
          });
        await mkdir(dir, { recursive: true });
        await save("# Model\n");
        await writeThreatModel(dir);
        if (recovery) await save("# Updated model\n");
        throw new Error("Stopped after checkpoint");
      });
      const { resultsPath } = await runMultiscan(
        options(paths, security, {
          ...settings,
          recoverScan: recovery ? async () => undefined : undefined,
        }),
      );
      const receipt = (await results(resultsPath)).at(-1)!;
      expect(receipt).toMatchObject({
        status: "failed",
        error: "Stopped after checkpoint",
      });
      expect(receipt["threatModelPath"]).toBe(recovery ? undefined : path);
      expect(await readFile(path, "utf8")).toContain("# Model");
      if (recovery) expect((await lstat(checkout)).isDirectory()).toBe(true);
      else
        await expect(lstat(checkout)).rejects.toMatchObject({ code: "ENOENT" });
    },
  );

  test.each(["retry", "recover"])(
    "canceling at start leaves a valid receipt for %s",
    async (mode) => {
      const { paths } = await repositoryFixture("cancel-start", "repo");
      const controller = new AbortController();
      const run = mock(completeRun);
      const configured = options(paths, client(run));
      const reason = new Error("Stopped at start");
      await expect(
        runMultiscan({
          ...configured,
          signal: controller.signal,
          onProgress: ({ status }) => {
            if (status === "started") controller.abort(reason);
          },
        }),
      ).rejects.toBe(reason);
      expect(run).not.toHaveBeenCalled();
      expect(await results(join(paths.output, "results.jsonl"))).toMatchObject([
        {
          attempt: 1,
          outputDir: join(paths.output, "artifacts", "repo", "attempt-1"),
        },
      ]);
      expect(
        await runMultiscan({
          ...configured,
          recoverScan: mode === "recover" ? async () => undefined : undefined,
        }),
      ).toMatchObject({ completed: 1 });
    },
  );

  test.each(["preflight", "registration", "registered"])(
    "canceling recovery during %s keeps the right attempt for the next recovery",
    async (phase) => {
      const { paths } = await repositoryFixture("cancel-preflight", "repo");
      await runMultiscan(
        options(paths, client(rejecting("Stopped")), { maxAttempts: 1 }),
      );
      const controller = new AbortController();
      const reason = new Error("Interrupted recovery");
      const security = client(async (_, scan = {}) => {
        if (phase === "registration") scan.onScanRegistrationStart?.();
        if (phase === "registered")
          scan.onScanRegistered?.({
            scanId: "saved",
            scanDir: scan.outputDir!,
          });
        controller.abort(reason);
        throw reason;
      });
      await expect(
        runMultiscan(
          options(paths, security, {
            recoverScan: async () => undefined,
            signal: controller.signal,
          }),
        ),
      ).rejects.toBe(reason);
      const recoverScan = mock((dir: string) => completedScan(dir));
      const recovered = await runMultiscan(
        options(paths, client(rejecting("Unexpected scan")), { recoverScan }),
      );
      expect(recovered.completed).toBe(1);
      expect(recoverScan.mock.calls.map(([dir]) => basename(dir))).toEqual([
        phase === "preflight" ? "attempt-1" : "attempt-2",
      ]);
    },
  );

  test.each(["lookup", "checkout setup", "artifacts", "recovery-checkouts"])(
    "canceling recovery during %s keeps the interrupted attempt visible",
    async (phase) => {
      const { paths } = await repositoryFixture("cancel-lookup", "repo");
      const configured = options(paths, client(rejecting("Stopped")), {
        maxAttempts: 1,
      });
      await runMultiscan(configured);
      const controller = new AbortController();
      const reason = new Error(`Canceled during ${phase}`);
      const onProgress = mock(() => {});
      const stopAt =
        phase === "checkout setup"
          ? join("recovery-checkouts", "repo")
          : join(phase, "repo", "attempt-2");
      const create = filesystem.mkdir;
      using _mkdir = spyOn(filesystem, "mkdir").mockImplementation((async (
        ...args: Parameters<typeof create>
      ) => {
        const path = await create(...args);
        if (String(args[0]).endsWith(stopAt)) controller.abort(reason);
        return path;
      }) as typeof create);
      await expect(
        runMultiscan({
          ...configured,
          signal: controller.signal,
          onProgress,
          recoverScan: async () => {
            if (phase === "lookup") controller.abort(reason);
            return undefined;
          },
        }),
      ).rejects.toBe(reason);
      expect(await readdir(join(paths.output, "artifacts", "repo"))).toEqual([
        "attempt-1",
      ]);
      if (phase === "lookup") expect(onProgress).not.toHaveBeenCalled();
      if (phase === "recovery-checkouts") {
        expect(await readdir(join(paths.output, phase, "repo"))).toEqual([]);
        _mkdir.mockRestore();
        const retry = await runMultiscan(
          options(paths, client(completeRun), {
            maxAttempts: 1,
            recoverScan: async () => undefined,
          }),
        );
        expect((await results(retry.resultsPath)).at(-1)).toMatchObject({
          attempt: 2,
          status: "completed",
        });
      }
    },
  );

  test("canceled recovery retains the new checkout and attempt without appending a failure receipt", async () => {
    const { paths } = await repositoryFixture("cancel-recovery", "repo");
    await runMultiscan(
      options(paths, client(rejecting("Stopped")), { maxAttempts: 1 }),
    );
    const before = await readFile(join(paths.output, "results.jsonl"), "utf8");
    const controller = new AbortController();
    let retained = "";
    await expect(
      runMultiscan(
        options(
          paths,
          client(async (checkout, scan = {}) => {
            retained = checkout;
            await writeFile(join(scan.outputDir!, "checkpoint"), "keep");
            controller.abort(new Error("Interrupted recovery"));
            controller.signal.throwIfAborted();
            throw new Error("Unreachable");
          }),
          { recoverScan: async () => undefined, signal: controller.signal },
        ),
      ),
    ).rejects.toThrow("Interrupted recovery");
    expect(await readFile(join(retained, "src", "app.ts"), "utf8")).toContain(
      "cancel-recovery",
    );
    expect(
      await readFile(
        join(paths.output, "artifacts", "repo", "attempt-2", "checkpoint"),
        "utf8",
      ),
    ).toBe("keep");
    expect(await readFile(join(paths.output, "results.jsonl"), "utf8")).toBe(
      before,
    );
  });

  test("offers recovery for an occupied attempt even while its knowledge is unavailable", async () => {
    const { paths } = await repositoryFixture("repo");
    const document = join(paths.root, "context.md");
    await writeFile(document, "Original");
    const run = mock(completeRun);
    const bulk = bulkCli(paths, run, ["--knowledge-base", document]);
    const { summary } = await bulk();
    const ledger = summary.resultsPath;
    const [receipt] = await results(ledger);
    const scanDir = receipt!["outputDir"] as string;
    const checkout = join(paths.output, "checkouts", "repo");
    await mkdir(checkout);
    const note = join(checkout, "source");
    const checkpoint = join(scanDir, "checkpoint");
    await writeFile(note, "Retained checkout");
    // Model a stopped attempt with no receipt and only a checkpoint.
    await rm(ledger);
    await rm(scanDir, { recursive: true });
    await mkdir(scanDir, { mode: 0o700 });
    await writeFile(checkpoint, "Retained scan");
    await rm(document);
    const { stderr } = await bulk(["--max-attempts", "3"], 2);
    expect(stderr).toContain("--recover");
    expect(stderr).not.toContain("--archive-existing");
    expect(await results(ledger)).toMatchObject([
      {
        status: "failed",
        attempt: 1,
        error: expect.stringContaining("--recover"),
      },
    ]);
    expect((await results(ledger))[0]).not.toHaveProperty(
      "knowledgeBaseFailure",
    );
    expect(run).toHaveBeenCalledTimes(1);
    await writeFile(document, "Original");
    expect((await bulk(["--recover"])).summary).toMatchObject({
      completed: 1,
      failed: 0,
    });
    expect(run).toHaveBeenCalledTimes(2);
    expect((await results(ledger))[1]).toMatchObject({
      status: "completed",
      attempt: 2,
    });
    expect(await readFile(note, "utf8")).toBe("Retained checkout");
    expect(await readFile(checkpoint, "utf8")).toBe("Retained scan");
  });

  test("CLI escapes failure controls but preserves the complete diagnostic in the ledger", async () => {
    const { paths } = await repositoryFixture("repo");
    const failure = "Bulk failed: token=SYNTHETIC_VALUE\u001b[2J\ncontinued";
    const { summary, stderr } = await bulkCli(paths, rejecting(failure))(
      ["--max-attempts", "1"],
      2,
    );
    expect(stderr).toContain(
      "Bulk failed: token=SYNTHETIC_VALUE [2J continued\n",
    );
    expect(stderr).not.toContain("\u001b");
    expect(await results(summary.resultsPath)).toMatchObject([
      { status: "failed", error: failure },
    ]);
  });

  test("rejects corrupt receipts before binding repaired knowledge inputs", async () => {
    const { paths } = await repositoryFixture("knowledge-repair");
    const document = join(paths.root, "context.md");
    const configured = options(paths, client(completeRun), {
      knowledgeBasePaths: [document],
      maxAttempts: 1,
    });
    const { resultsPath } = await runMultiscan(configured);
    const manifest = join(paths.output, "manifest.json");
    const before = await readFile(manifest);
    const original = await readFile(resultsPath);
    await writeFile(resultsPath, "{}\n");
    await writeFile(document, "Provisional context.");
    await expect(runMultiscan(configured)).rejects.toThrow(resultsPath + ":1:");
    expect(await readFile(manifest)).toEqual(before);
    await writeFile(resultsPath, original);
    await writeFile(document, "Corrected context.");
    expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
  });

  test("a damaged attempt leaves its receipt intact and the next row recoverable", async () => {
    const { paths, source } = await repositoryFixture("damaged");
    await appendFile(paths.input, `next,${source.path},${source.revision}\n`);
    const start = options(paths, client(rejecting("interrupted")), {
      maxAttempts: 1,
    });
    const { resultsPath } = await runMultiscan(start);
    const before = await results(resultsPath);
    const occupied = join(paths.output, "artifacts", "damaged", "attempt-1");
    await rm(occupied, { recursive: true });
    await writeFile(occupied, "occupied");
    const onProgress = mock();
    const recover = (maxAttempts: number) =>
      runMultiscan(
        options(paths, client(completeRun), {
          maxAttempts,
          onProgress,
          recoverScan: async () => undefined,
        }),
      );
    expect(await recover(1)).toMatchObject({ failed: 1, completed: 1 });
    expect(onProgress).toHaveBeenCalledWith({
      repository: "damaged",
      status: "failed",
      attempt: 1,
      error: "Multiscan output paths must be directories.",
    });
    expect(await results(resultsPath)).toMatchObject([
      ...before,
      { id: "next", status: "completed", attempt: 2 },
    ]);
    expect(await recover(2)).toMatchObject({
      failed: 0,
      completed: 2,
      skipped: 1,
    });
    expect((await results(resultsPath)).at(-1)).toMatchObject({
      id: "damaged",
      attempt: 2,
    });
    expect(await readFile(occupied, "utf8")).toBe("occupied");
  });

  test("distinguishes denied retries from measured failures after a completed scan", async () => {
    const { paths } = await repositoryFixture("budget");
    const { ledger, receipt, configured, run } = await sealed(paths);
    const denial = {
      id: "Budget",
      attempt: 2,
      status: "failed",
      operationId: receipt!["operationId"],
      error: BATCH_COST_EXHAUSTED,
    };
    await appendFile(ledger, JSON.stringify(denial) + "\n");
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 1,
    });
    expect(run).toHaveBeenCalledTimes(1);
    await appendFile(
      ledger,
      JSON.stringify({
        ...denial,
        attempt: 3,
        measurement: { coverage: "partial" },
      }) + "\n",
    );
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 0,
    });
    expect((await results(ledger)).at(-1)).toMatchObject({
      attempt: 4,
      operationId: denial.operationId,
    });
  });

  test.each([
    [false, [42]],
    [true, [42]],
    [true, null],
  ] as const)(
    "uses saved path bindings only for scoped scans (scoped=%p, paths=%p)",
    async (scoped, resolvedPaths) => {
      const { paths } = await repositoryFixture("bindings");
      const { ledger, receipt, configured, run } = await sealed(
        paths,
        scoped
          ? {
              scanOptionsByMode: { standard: { target: ["src"] } },
            }
          : {},
      );
      await writeFile(
        ledger,
        JSON.stringify({ ...receipt, resolvedPaths }) + "\n",
      );
      const summary = await runMultiscan(configured);
      expect(summary.skipped).toBe(scoped ? 0 : 1);
      expect(run).toHaveBeenCalledTimes(scoped ? 2 : 1);
    },
  );

  test("keeps malformed scan bindings out of replay and retry telemetry", async () => {
    const { paths } = await repositoryFixture("retry");
    const { ledger, receipt, configured, scanDir } = await sealed(paths);
    const bytes = await artifactBytes(scanDir);
    await writeFile(
      ledger,
      JSON.stringify({
        ...receipt,
        scanId: 7,
        operationId: { invalid: true },
      }) + "\n",
    );
    const recoverScan = mock(
      rejecting("Rejected artifacts must not be resumed"),
    );
    expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
      completed: 1,
      skipped: 0,
    });
    expect(recoverScan).not.toHaveBeenCalled();
    expect(await artifactBytes(scanDir)).toEqual(bytes);
    const retry = (await results(ledger)).at(-1)!;
    expect(retry["attempt"]).toBe(2);
    expect(retry["operationId"]).toBeString();
  });

  test("recovers an old attempt-zero denial after a pre-scan failure", async () => {
    const { paths } = await repositoryFixture("denied");
    await mkdir(join(paths.output, "checkouts", "denied"), { recursive: true });
    const configured = options(paths, client(completeRun), { maxAttempts: 1 });
    const { resultsPath } = await runMultiscan(configured);
    const [previous] = await results(resultsPath);
    expect(previous).toMatchObject({ checkoutOccupied: true, attempt: 1 });
    const denied = {
      ...previous,
      checkoutOccupied: undefined,
      attempt: 0,
      outputDir: join(paths.output, "artifacts", "denied", "attempt-0"),
      error:
        "The invocation cost limit is exhausted. No further scan attempts can start.",
    };
    const before = await readFile(resultsPath, "utf8");
    const recover = () =>
      runMultiscan({ ...configured, recoverScan: async () => undefined });
    const root = join(paths.output, "artifacts", "denied");
    {
      const list = filesystem.readdir;
      using _listing = spyOn(filesystem, "readdir").mockImplementation(
        async (...args) => {
          const entries = await Reflect.apply(list, filesystem, args);
          if (args[0] === root) {
            await rename(root, root + "-original");
            await writeFile(root, "occupied");
          }
          return entries;
        },
      );
      await expect(recover()).rejects.toThrow(
        "output paths must be directories",
      );
      expect(await readFile(resultsPath, "utf8")).toBe(before);
      await rm(root);
    }
    await appendFile(
      resultsPath,
      JSON.stringify({ ...denied, error: "Other failure" }) + "\n",
    );
    await expect(recover()).rejects.toThrow("positive integer receipt attempt");
    await writeFile(resultsPath, before + JSON.stringify(denied) + "\n");
    expect(await recover()).toMatchObject({ completed: 1, skipped: 0 });
    expect((await results(resultsPath)).at(-1)).toMatchObject({ attempt: 2 });
  });

  test("pinpoints invalid committed receipts before scanning or backing up a torn tail", async () => {
    const { paths } = await repositoryFixture("repo");
    const run = mock(completeRun);
    const bulk = bulkCli(paths, run);
    const { summary } = await bulk();
    const ledger = summary.resultsPath;
    const valid = await readFile(ledger, "utf8");
    const receipt = JSON.parse(valid);
    const report = join(receipt.outputDir, "report.md");
    const originalReport = await readFile(report);
    const unsupported = JSON.stringify({
      ...receipt,
      cost,
      status: "unsupported",
    });
    const damaged = [
      "{",
      "null",
      '{"id":42,"attempt":1}',
      '{"id":"unknown","attempt":1}',
      JSON.stringify({
        ...receipt,
        attempt: "1/../../../../other-scan",
        outputDir: join(paths.root, "other-scan"),
        cleanupPending: "recovery-checkout",
      }),
      ...[
        ...[undefined, "1", 0, 1.5, 2 ** 53].map((attempt) => ({ attempt })),
        {
          status: "failed",
          attempt: 0,
          error: "interrupted",
          policyFailed: undefined,
          outputDir: join(paths.output, "artifacts", "repo", "attempt-0"),
        },
        { id: " " },
        { id: " repo " },
        { id: "repo." },
        { id: "CON" },
        { status: "pending" },
        { outputDir: undefined },
        { outputDir: join(paths.root, "\0", "artifacts", "repo", "attempt-1") },
        { outputDir: join("artifacts", "repo", "attempt-1") },
        { outputDir: join(paths.output, "artifacts", "other", "attempt-1") },
        { outputDir: join(paths.output, "artifacts", "repo", "attempt-2") },
        { knowledgeBaseFailure: "false" },
        { cleanupPending: "recover" },
        { checkoutOccupied: "false" },
        { policyFailed: "true" },
        { policyFailed: true, knowledgeBaseFailure: true, status: "failed" },
        { status: "completed", checkoutOccupied: true },
      ].map((fields) => JSON.stringify({ ...receipt, ...fields })),
    ];
    const verify = async (line: string, recover: boolean) => {
      const prefix = Buffer.from(valid + "\n" + line + "\n");
      const contents = recover
        ? Buffer.concat([prefix, Buffer.from(valid), Buffer.from([0xe2, 0x82])])
        : prefix;
      await writeFile(ledger, contents);
      const { stderr } = await bulk(recover ? ["--recover"] : [], 2);
      expect(stderr, line).toContain(ledger + ":3:");
      expect(stderr).toContain("Restore a complete");
      expect(stderr).toContain("new --output-dir");
      expect(await readFile(ledger)).toEqual(contents);
      expect(await readFile(report)).toEqual(originalReport);
      expect(await backupFiles(ledger)).toEqual([]);
      return stderr;
    };
    await verify("{", false);
    expect(await verify(unsupported, false)).toContain("receipt status");
    for (const line of damaged) await verify(line, true);
    const priced = JSON.stringify({ ...receipt, cost, id: "REPO" }) + "\n";
    await writeFile(ledger, priced);
    expect((await bulk()).summary).toMatchObject({
      completed: 1,
      skipped: 1,
      failed: 0,
    });
    expect(await readFile(ledger, "utf8")).toBe(priced);
    expect(run).toHaveBeenCalledTimes(1);
  });

  test("neither rerun nor recovery can reuse exhausted attempt numbers", async () => {
    const { paths } = await repositoryFixture("repo");
    const { resultsPath: ledger } = await runMultiscan(
      options(paths, client(rejecting("Initial failure")), { maxAttempts: 1 }),
    );
    const original = await readFile(ledger);
    const [receipt] = await results(ledger);
    const root = join(paths.output, "artifacts", "repo");
    const attempt = Number.MAX_SAFE_INTEGER;
    const outputDir = join(root, "attempt-" + attempt);
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    const recovery = { ...configured, recoverScan: async () => undefined };
    async function exhausted(input: MultiscanOptions) {
      const saved = await readFile(ledger);
      const directories = await readdir(root);
      await expect(runMultiscan(input)).rejects.toThrow("attempt numbers");
      expect(run).not.toHaveBeenCalled();
      expect(await readFile(ledger)).toEqual(saved);
      expect(await readdir(root)).toEqual(directories);
    }

    await writeFile(
      ledger,
      JSON.stringify({ ...receipt, attempt, outputDir }) + "\n",
    );
    await exhausted(configured);
    await exhausted(recovery);

    // Recovery must also count directories missing from the ledger.
    await writeFile(ledger, original);
    await mkdir(outputDir);
    await exhausted(recovery);
  });

  test("recovers exact receipt bytes across malformed UTF-8 and an interrupted code point", async () => {
    const { paths } = await repositoryFixture("complete");
    const { ledger, receipt, configured, run } = await sealed(paths);
    // The decoded prefix has two replacement characters. Re-encoding it
    // changes the byte offset of the final newline.
    const prefix = Buffer.concat([
      Buffer.from(JSON.stringify(receipt).slice(0, -1) + ',"note":"é中🧪'),
      Buffer.from([0xff, 0xfe]),
      Buffer.from('"}\n'),
    ]);
    const tail = Buffer.concat([
      Buffer.from('{"error":"'),
      Buffer.from([0xf0, 0x9f, 0xa7]),
    ]);
    await writeFile(ledger, Buffer.concat([prefix, tail]));
    const recoverScan = mock(rejecting("Do not resume the complete attempt"));
    for (let retry = 0; retry < 2; retry++) {
      expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(await readFile(ledger)).toEqual(prefix);
      expect(await backupFiles(ledger)).toEqual([tail]);
    }
    expect(run).toHaveBeenCalledTimes(1);
    expect(recoverScan).not.toHaveBeenCalled();
    // An ordinary rerun discards an uncommitted fragment without a new backup.
    await appendFile(ledger, '{"incomplete":');
    await runMultiscan(configured);
    expect(await readFile(ledger)).toEqual(prefix);
    expect(await backupFiles(ledger)).toEqual([tail]);
  });

  test.each(["backup", "truncate"] as const)(
    "preserves both records when interrupted tail %s fails",
    async (operation) => {
      const { paths } = await repositoryFixture("interrupted");
      const { ledger, configured, run } = await sealed(paths);
      const tail = Buffer.from([0xc3]);
      await appendFile(ledger, tail);
      const damaged = await readFile(ledger);
      const failure = new Error(operation);
      const write = filesystem.writeFile;
      using _write = spyOn(filesystem, "writeFile").mockImplementation(
        async (...args) => {
          if (
            operation === "backup" &&
            String(args[0]).startsWith(ledger + ".interrupted-")
          )
            throw failure;
          return write(...args);
        },
      );
      const truncation = mock(async () => {
        throw failure;
      });
      const open = filesystem.open;
      using _open = spyOn(filesystem, "open").mockImplementation(
        async (...args: Parameters<typeof open>) => {
          const file = await open(...args);
          if (String(args[0]) === ledger) file.truncate = truncation;
          return file;
        },
      );
      await expect(
        runMultiscan({ ...configured, recoverScan: async () => undefined }),
      ).rejects.toBe(failure);
      expect(await readFile(ledger)).toEqual(damaged);
      expect(run).toHaveBeenCalledTimes(1);
      if (operation === "backup") expect(truncation).not.toHaveBeenCalled();
      expect(await backupFiles(ledger)).toEqual(
        operation === "backup" ? [] : [tail],
      );
      await expectCleanup(paths.output);
    },
  );

  test("retries a committed failure after saving its interrupted tail and leaves untouched rows alone", async () => {
    const { paths, source } = await repositoryFixture("failed");
    await appendFile(
      paths.input,
      "untouched," + source.path + "," + source.revision + "\n",
    );
    const tasks = ["failed", "untouched"].map((id) => ({
      id,
      repository: source.path,
      revision: source.revision,
      mode: "standard",
    }));
    await mkdir(paths.output);
    await writeCompactJson(join(paths.output, "manifest.json"), {
      version: 2,
      tasks,
    });
    // Only an attempt with a representable number can be resumed.
    await mkdir(
      join(paths.output, "artifacts", "untouched", "attempt-9007199254740992"),
      { recursive: true },
    );
    const tail = '{"id":"failed","status":';
    const receipt = {
      ...tasks[0],
      status: "failed",
      attempt: 1,
      outputDir: join(paths.output, "artifacts", "failed", "attempt-1"),
    };
    const ledger = join(paths.output, "results.jsonl");
    await writeFile(ledger, JSON.stringify(receipt) + "\n" + tail);
    const run = mock(completeRun);
    const summary = await runMultiscan(
      options(paths, client(run), { recoverScan: async () => undefined }),
    );
    expect(summary).toMatchObject({
      total: 2,
      completed: 1,
      failed: 0,
      skipped: 1,
    });
    expect(run).toHaveBeenCalledTimes(1);
    expect(await backupFiles(ledger)).toEqual([Buffer.from(tail)]);
    expect(await results(ledger)).toMatchObject([
      receipt,
      { id: "failed", status: "completed", attempt: 2 },
    ]);
  });

  test("recovery preserves occupied attempts and checkouts while retrying only failed repositories", async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "recovery");
    await writeFile(
      paths.input,
      `id,repository,revision,mode\nfailed,${source.path},${source.revision},deep\ndone,${source.path},${source.revision},deep\n`,
    );
    const failedDir = join(paths.output, "artifacts", "failed", "attempt-1");
    const first = await runMultiscan(
      options(
        paths,
        client(async (_repo, scan = {}) => {
          if (scan.outputDir === failedDir) throw new Error("Interrupted scan");
          return completedScan(scan.outputDir!, "partial");
        }),
        { maxAttempts: 1 },
      ),
    );
    const before = await readFile(first.resultsPath, "utf8");
    const orphan = join(paths.output, "artifacts", "failed", "attempt-5");
    const checkout = join(paths.output, "checkouts", "failed");
    await mkdir(orphan, { recursive: true });
    await mkdir(checkout, { recursive: true });
    await writeFile(join(orphan, "checkpoint"), "keep checkpoint");
    await writeFile(join(checkout, "source"), "keep checkout");
    await recordFixtureRequest(
      checkout,
      { outputDir: orphan, mode: "deep" },
      source.revision,
    );
    await recordFixtureAuthority(orphan);
    const inode = (await lstat(checkout)).ino;
    const resumed = mock(resolving<undefined, [string]>(undefined));
    const runs = mock<SecurityClient["run"]>(async (repo, scan = {}) => {
      expect(repo).not.toBe(checkout);
      expect(git(repo, "rev-parse", "HEAD")).toBe(source.revision);
      expect(scan.mode).toBe("deep");
      expect(scan.outputDir).toBe(
        join(paths.output, "artifacts", "failed", "attempt-6"),
      );
      return completedScan(scan.outputDir!);
    });
    const configured = options(paths, client(runs), {
      maxAttempts: 1,
      recoverScan: resumed,
    });
    const result = await runMultiscan(configured);
    expect(result).toMatchObject({
      completed: 2,
      failed: 0,
      skipped: 1,
    });
    expect(runs.mock.calls.length).toBe(1);
    expect(resumed.mock.calls.map(([value]) => value)).toEqual([orphan]);
    expect((await lstat(checkout)).ino).toBe(inode);
    expect(await readFile(join(checkout, "source"), "utf8")).toBe(
      "keep checkout",
    );
    expect(await readFile(join(orphan, "checkpoint"), "utf8")).toBe(
      "keep checkpoint",
    );
    expect(
      (await readFile(result.resultsPath, "utf8")).startsWith(before),
    ).toBe(true);
    expect((await results(result.resultsPath)).at(-1)).toMatchObject({
      id: "failed",
      attempt: 6,
      status: "completed",
    });
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 2,
      failed: 0,
      skipped: 2,
    });
    expect(runs).toHaveBeenCalledTimes(1);
    expect(resumed).toHaveBeenCalledTimes(1);
    expect((await lstat(checkout)).ino).toBe(inode);
    expect(await readFile(join(checkout, "source"), "utf8")).toBe(
      "keep checkout",
    );
  });

  test("keeps the original resumable attempt after knowledge and transport failures, reserving each new number", async () => {
    const { paths } = await repositoryFixture("retained");
    const document = join(paths.root, "context.md");
    await writeFile(document, "context");
    const run = mock(completeRun).mockImplementation(rejecting("Stopped"));
    const configured = options(paths, client(run), {
      knowledgeBasePaths: [document],
      maxAttempts: 1,
    });
    const { resultsPath: ledger } = await runMultiscan(configured);
    const original = join(paths.output, "artifacts", "retained", "attempt-1");
    await mkdir(original, { recursive: true });
    await writeFile(join(original, "checkpoint"), "Retained");
    const recoverScan = mock(async (_path: string) => {
      throw new Error("Resume transport failed");
    });
    const recovery = { ...configured, recoverScan, maxAttempts: 3 };
    await rm(document);
    await runMultiscan({ ...configured, maxAttempts: 2 });
    await runMultiscan(recovery);
    expect(recoverScan).not.toHaveBeenCalled();
    await writeFile(document, "context");
    expect(await runMultiscan(recovery)).toMatchObject({
      failed: 1,
      completed: 0,
    });
    expect(recoverScan.mock.calls.map(([dir]) => dir)).toEqual([original]);
    const attempted = await results(ledger);
    expect(attempted.map((row) => row["attempt"])).toEqual([1, 2, 3, 1, 1]);
    expect(attempted.at(-1)).toMatchObject({
      status: "failed",
      outputDir: original,
      error: "Resume transport failed",
    });
    expect(await readFile(join(original, "checkpoint"), "utf8")).toBe(
      "Retained",
    );
    run.mockImplementation(completeRun);
    await runMultiscan(configured);
    expect((await results(ledger)).at(-1)).toMatchObject({
      status: "completed",
      attempt: 4,
    });
  });

  test.each(["checkouts", "recovery-checkouts"])(
    "keeps the %s root protected when resuming an existing attempt",
    async (layout) => {
      const { paths, source } = await repositoryFixture("retained");
      const configured = options(paths, client(rejecting("Stopped")), {
        maxAttempts: 1,
      });
      const { resultsPath: ledger } = await runMultiscan(configured);
      const original = join(paths.output, "artifacts", "retained", "attempt-1");
      await mkdir(original, { recursive: true });
      await writeFile(join(original, "checkpoint"), "Retained");
      const checkout = join(
        paths.output,
        layout,
        "retained",
        layout === "checkouts" ? "" : "attempt-1",
      );
      await mkdir(checkout, { recursive: true });
      await writeFile(join(checkout, "source"), "Retained checkout");
      await recordFixtureRequest(
        checkout,
        { outputDir: original, mode: "standard" },
        source.revision,
      );
      await recordFixtureAuthority(original);
      const recoverScan = mock(async (dir: string) => {
        const { manifest, findings, cost } = await completedScan(dir);
        // Older resumptions need a separate threat model lookup.
        return { manifest, findings, cost };
      });
      expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
        completed: 1,
      });
      expect((await results(ledger)).at(-1)).toMatchObject({
        attempt: 1,
        outputDir: original,
        status: "completed",
      });
      expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(recoverScan.mock.calls.map(([dir]) => dir)).toEqual([original]);
      expect(await readFile(join(original, "checkpoint"), "utf8")).toBe(
        "Retained",
      );
      expect(await readFile(join(checkout, "source"), "utf8")).toBe(
        "Retained checkout",
      );
    },
  );

  test.each([
    ["high", 3],
    ["critical", 0],
  ] as const)(
    "recovery applies the %s threshold to a sealed high finding despite missing or stale receipt flags",
    async (failureSeverity, expectedCount) => {
      const { paths } = await repositoryFixture("policy-recovery", "repo");
      const configured = options(paths, client(rejecting("Interrupted scan")), {
        maxAttempts: 1,
        scanPrompt: "Shared scan instructions.",
        scanOptionsByMode: { standard: { failureSeverity } },
      });
      await runMultiscan(configured);
      await mkdir(join(paths.output, "artifacts", "repo", "attempt-1"), {
        recursive: true,
      });
      const result = await runMultiscan({
        ...configured,
        recoverScan: async (scanDir, prompts) => {
          expect(prompts.scanPrompt).toBe("Shared scan instructions.");
          const { manifest, findings, review } = await completedScan(scanDir);
          // The sealed coverage summary (including zero) supersedes inline review counts.
          manifest.scan.review = { excludedPaths: [], deferredCount: 3 };
          if (expectedCount === 3) {
            delete manifest.scan.coverageRef;
            manifest.scan.mode = "repository";
            manifest.scan.artifacts = manifest.scan.artifacts.filter(
              (artifact) => artifact.path !== "coverage.json",
            );
          }
          await writeFile(
            join(scanDir, "scan-manifest.json"),
            JSON.stringify(manifest),
          );
          await reseal(scanDir);
          // The worker returns stale in-memory values after the artifacts are sealed.
          findings.findings[0]!.severity.level =
            failureSeverity === "high" ? "low" : "critical";
          review.deferredCount = expectedCount === 0 ? 3 : 0;
          return { manifest, findings, review, cost: null };
        },
      });
      expect(result).toMatchObject({
        completed: 1,
        failed: 0,
        policyFailed: failureSeverity === "high",
      });
      const records = await results(result.resultsPath);
      expect(records[0]).not.toHaveProperty("deferredCount");
      expect(records.at(-1)).toMatchObject({
        attempt: 1,
        deferredCount: expectedCount,
        policyFailed: failureSeverity === "high",
      });
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        skipped: 1,
        policyFailed: failureSeverity === "high",
      });
      for (const flag of [undefined, failureSeverity !== "high"]) {
        records.at(-1)!["policyFailed"] = flag;
        records.at(-1)!["deferredCount"] = expectedCount === 0 ? 3 : 0;
        await writeFile(
          result.resultsPath,
          records.map((r) => JSON.stringify(r)).join("\n") + "\n",
        );
        const counts: number[] = [];
        expect(
          await runMultiscan({
            ...configured,
            onProgress: ({ deferredCount }) => {
              if (deferredCount !== undefined) counts.push(deferredCount);
            },
          }),
        ).toMatchObject({
          completed: 1,
          skipped: 1,
          policyFailed: failureSeverity === "high",
        });
        expect(counts).toEqual(expectedCount === 0 ? [] : [expectedCount]);
      }
    },
  );

  test("bulk recovery requires an existing campaign and a CSV", async () => {
    const { paths } = await repositoryFixture("missing-campaign", "repo");
    for (const args of [
      ["--recover"],
      [paths.input, "--output-dir", paths.output, "--recover"],
    ]) {
      const { stderr: error } = await expectCliExit(
        2,
        ["bulk-scan", ...args],
        dependencies(),
      );
      expect(error).toMatch(/recovery requires/i);
    }
  });

  const incomplete = "Multiscan repository coverage is incomplete.";
  const previousStatus = "completed_with_incomplete_coverage";

  test.each([
    ["partial", { coverage: "partial" }, false, false],
    ["partial with missing report", { coverage: "partial" }, false, true],
    [
      "stale",
      {
        coverage: "complete",
        warnings: ["cost_estimate_covers_earlier_usage"],
      },
      false,
      false,
    ],
    ["complete", { coverage: "complete" }, true, false],
    ["legacy", undefined, true, false],
  ] satisfies [
    string,
    { coverage: string; warnings?: string[] } | undefined,
    boolean,
    boolean,
  ][])(
    "bulk recovery reports only whole scan prices for %s usage",
    async (_, usage, priced, missingReport) => {
      const { paths } = await repositoryFixture("recovered-cost", "repo");
      const configured = options(paths, client(rejecting("Interrupted scan")), {
        maxAttempts: 1,
      });
      await runMultiscan(configured);
      await mkdir(join(paths.output, "artifacts", "repo", "attempt-1"), {
        recursive: true,
      });
      const result = await runMultiscan({
        ...configured,
        recoverScan: async (scanDir) => {
          await completedScan(scanDir);
          if (missingReport) await rm(join(scanDir, "report.md"));
          return { alreadyCompleted: true, cost, usage };
        },
      });
      expect(result.completed).toBe(missingReport ? 0 : 1);
      const receipt = (await results(result.resultsPath)).at(-1)!;
      expect(receipt["usage"]).toEqual(usage);
      expect(receipt["cost"]).toEqual(priced ? cost : undefined);
    },
  );

  test("retains the cost of a partial result exactly once across missing and restored inputs", async () => {
    const { paths } = await repositoryFixture("sealed");
    const document = join(paths.root, "context.md");
    await writeFile(document, "Original");
    const run = mock<SecurityClient["run"]>(async (_checkout, scan = {}) =>
      Object.assign(await completedScan(scan.outputDir!, "partial"), { cost }),
    );
    const configured = options(paths, client(run), {
      knowledgeBasePaths: [document],
    });
    const onProgress = mock();
    const initial = await runMultiscan({ ...configured, onProgress });
    expect(onProgress.mock.calls.map(([event]) => event)).toMatchObject([
      { repository: "sealed", status: "started", attempt: 1 },
      { repository: "sealed", status: "completed", attempt: 1 },
    ]);
    await rm(document);
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 0,
      failed: 1,
    });
    await writeFile(document, "Original");
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 1,
    });
    expect(run).toHaveBeenCalledTimes(1);
    const receipts = await results(initial.resultsPath);
    expect(receipts.map((row) => row["cost"])).toEqual([
      cost,
      undefined,
      undefined,
    ]);
  });

  const warning = "Scan coverage is partial; results may be incomplete.";
  test.each([
    ["failed", incomplete, "partial", true],
    [previousStatus, undefined, "partial", true],
    [previousStatus, incomplete, "unknown", true],
    ["failed", "Worker exited unexpectedly.", "partial", false],
  ] as const)(
    "reads a sealed legacy %s receipt with %s",
    async (status, error, coverage, skip) => {
      const { paths, source } = await repositoryFixture("legacy");
      const outputDir = join(paths.output, "artifacts", "legacy", "attempt-1");
      await runMultiscan(
        options(
          paths,
          client((_checkout, scan = {}) =>
            completedScan(scan.outputDir!, coverage),
          ),
        ),
      );
      const receipt = {
        id: "LEGACY",
        warnings: { length: 1 },
        repository: source.path,
        revision: source.revision,
        mode: "standard",
        status,
        attempt: 1,
        outputDir,
        cost,
        ...(error === undefined
          ? { warning, warnings: ["Repository changed"] }
          : { error }),
      };
      const ledger = join(paths.output, "results.jsonl");
      const prior = {
        ...receipt,
        status: "failed",
        outputDir: join(paths.root, "previous/artifacts/legacy/attempt-1"),
      };
      await writeFile(
        ledger,
        JSON.stringify(prior) + "\n" + JSON.stringify(receipt) + "\n",
      );
      const run = mock(completeRun);
      const messages: string[] = [];
      const summary = await runMultiscan(
        options(paths, client(run), {
          onProgress: (event) => {
            if (event.warning) messages.push(event.warning);
          },
        }),
      );
      const expected =
        status === previousStatus && error === undefined
          ? ["Repository changed", warning]
          : [];
      expect(messages).toEqual(expected);
      if (expected.length)
        expect(summary.warnings).toEqual([
          { repository: "legacy", warnings: expected },
        ]);
      else expect(summary).not.toHaveProperty("warnings");
      expect(summary).toMatchObject({ completed: 1, skipped: skip ? 1 : 0 });
      expect(run).toHaveBeenCalledTimes(skip ? 0 : 1);
      const rows = await results(ledger);
      expect(rows.slice(0, 2)).toEqual([prior, receipt]);
      if (skip) expect(rows).toHaveLength(2);
      else expect(rows[2]).toMatchObject({ status: "completed", attempt: 2 });
    },
  );

  test("CLI accepts an unknown coverage result and skips it on resume", async () => {
    const { paths } = await repositoryFixture("repo");
    const run = mock<SecurityClient["run"]>((_checkout, scan = {}) =>
      completedScan(scan.outputDir!, "unknown"),
    );
    const bulk = bulkCli(paths, run);
    const initial = await bulk();
    expect(initial.stderr).toContain("repo completed (attempt 1)");
    expect(initial.summary).toMatchObject({
      completed: 1,
      failed: 0,
      skipped: 0,
    });
    expect((await bulk()).summary).toMatchObject({ completed: 1, skipped: 1 });
    expect(run).toHaveBeenCalledTimes(1);
  });

  test("retries actual failed manifests while retaining completed reports", async () => {
    const { paths } = await repositoryFixture("missing-artifact", "missing");

    const attempts = mock<SecurityClient["run"]>(
      async (_repository, scanOptions = {}) => {
        const result = await completedScan(
          scanOptions.outputDir!,
          attempts.mock.calls.length === 1 ? "partial" : "complete",
        );
        if (attempts.mock.calls.length === 1) {
          result.manifest.scan.status = "failed";
        }
        return result;
      },
    );
    const summary = await runMultiscan(options(paths, client(attempts)));

    expect(attempts.mock.calls.length).toBe(2);
    expect(summary).toMatchObject({ completed: 1, failed: 0 });
    expect(await results(summary.resultsPath)).toMatchObject([
      {
        id: "missing",
        status: "failed",
        attempt: 1,
        error: "Multiscan scan failed.",
      },
      { id: "missing", status: "completed", attempt: 2 },
    ]);
  });

  test("retries a failed attempt and records both durable receipts", async () => {
    const { paths } = await repositoryFixture("retry");
    const failure = "temporary failure: token=SYNTHETIC_MULTISCAN_TOKEN";
    const document = join(paths.root, "architecture.md");
    await writeFile(document, "Synthetic architecture.");
    const knowledgeBasePaths = [document];

    const operationIds: string[] = [];
    const summary = await runMultiscan(
      options(
        paths,
        client(async (_repository, scanOptions = {}) => {
          expect(scanOptions.knowledgeBasePaths).toEqual(knowledgeBasePaths);
          expect(scanOptions.telemetryContext?.operationId).toBeString();
          operationIds.push(scanOptions.telemetryContext!.operationId);
          if (operationIds.length === 1) {
            scanOptions.onWarning?.("Warning from the failed attempt.");
            throw new Error(failure);
          }
          return await completedScan(scanOptions.outputDir!);
        }),
        { knowledgeBasePaths },
      ),
    );

    expect(operationIds).toHaveLength(2);
    expect(new Set(operationIds).size).toBe(1);
    expect(summary).toMatchObject({ completed: 1, failed: 0 });
    expect(summary).not.toHaveProperty("warnings");
    expect(await results(summary.resultsPath)).toMatchObject([
      {
        id: "retry",
        status: "failed",
        attempt: 1,
        operationId: operationIds[0],
        error: failure,
        warnings: ["Warning from the failed attempt."],
      },
      {
        id: "retry",
        status: "completed",
        attempt: 2,
        operationId: operationIds[0],
      },
    ]);
  });

  test("does not reuse a campaign after its SARIF input changes", async () => {
    const { paths, source } = await repositoryFixture("project");
    const report = join(paths.root, "input.sarif");
    const sarif = snykSarif();
    const save = () => writeCompactJson(report, sarif);
    await save();
    const config = join(paths.root, "scan.json");
    await writeCompactJson(config, { scan: { inputs: ["input.sarif"] } });
    const run = mock(completeRun);
    const bulk = bulkCli(paths, run, ["-c", config]);
    expect((await bulk()).summary.completed).toBe(1);
    expect((await bulk(["--recover"])).summary.skipped).toBe(1);
    sarif.runs[0]!.results[0]!.message.text = "Updated alert";
    await save();
    expect((await bulk(["--recover"], 2)).stderr).toContain(
      "manifest does not match",
    );
    const security = new CodexSecurity();
    try {
      await expect(
        security.preflight(source.path, run.mock.lastCall![1]),
      ).rejects.toThrow("SARIF inputs changed");
    } finally {
      await security.close();
    }
    expect(run).toHaveBeenCalledTimes(1);
  });

  test("rejects changed tasks and scan settings before resuming", async () => {
    const { paths } = await repositoryFixture("repo");
    const { configured, run } = await sealed(paths);
    for (const setting of [
      { scanPrompt: "Different boundaries" },
      { postScanPrompt: "Draft fixes" },
      { maxCostUsd: 12.5 },
      { config: { codexOverrides: { model: "other-model" } } },
    ])
      await expect(runMultiscan({ ...configured, ...setting })).rejects.toThrow(
        "manifest does not match",
      );
    await writeFile(
      paths.input,
      (await readFile(paths.input, "utf8")).replace("repo,", "another,"),
    );
    await expect(runMultiscan(configured)).rejects.toThrow(
      "manifest does not match",
    );
    expect(run).toHaveBeenCalledTimes(1);
  });

  test.each([
    ["completed", "malformed manifest", false],
    ["completed", "invalid manifest", false],
    ["completed", "different revision", true],
    ["completed", "changed findings", true],
    ["completed", "failed", true],
    ["completed", "canceled", false],
    [previousStatus, "missing report", false],
    ["failed", "changed findings", false],
  ] as const)(
    "rescans a %s receipt with %s and preserves the rejected output",
    async (status, problem, recovery) => {
      const { paths } = await repositoryFixture("repo");
      const { run, configured, ledger, receipt, scanDir } = await sealed(paths);
      if (status !== "completed")
        await writeFile(
          ledger,
          JSON.stringify({ ...receipt, status, error: incomplete }) + "\n",
        );
      const manifest = join(scanDir, "scan-manifest.json");
      if (problem === "malformed manifest") await writeFile(manifest, "{");
      else if (problem === "invalid manifest") await writeFile(manifest, "{}");
      else if (problem === "changed findings")
        await appendFile(join(scanDir, "findings.json"), "\n");
      else if (problem === "missing report")
        await rm(join(scanDir, "report.md"));
      else {
        const value = JSON.parse(await readFile(manifest, "utf8"));
        if (problem === "different revision")
          value.scan.target.revision = "0".repeat(40);
        else value.scan.status = problem;
        await writeCompactJson(manifest, value);
        expect(
          (await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT })).manifest
            .scan.status,
        ).toBe(problem === "different revision" ? "completed" : problem);
      }
      const bytes = await artifactBytes(scanDir);
      const recoverScan = mock(
        rejecting("Rejected bundles must not be resumed"),
      );
      const summary = await runMultiscan({
        ...configured,
        recoverScan: recovery ? recoverScan : undefined,
      });
      expect(summary).toMatchObject({ completed: 1, skipped: 0 });
      expect(run).toHaveBeenCalledTimes(2);
      expect(recoverScan).not.toHaveBeenCalled();
      expect(await artifactBytes(scanDir)).toEqual(bytes);
      expect((await results(ledger))[1]).toMatchObject({
        attempt: 2,
        status: "completed",
        outputDir: join(dirname(scanDir), "attempt-2"),
      });
    },
  );

  test.each([
    ["scan ID", "", "", false],
    ["repository scope", "", "src", true],
    ["path scope", "src", "src/app.ts", true],
    ["coverage mode", "", "", true],
  ] as const)(
    "preserves a different completed scan and retries only the mismatched %s",
    async (mismatch, first, second, legacy) => {
      const { paths, source } = await repositoryFixture("project");
      await writeFile(
        paths.input,
        [
          "id,repository,revision,scope,mode",
          `first,${source.path},${source.revision},${first},standard`,
          `second,${source.path},${source.revision},${second},${mismatch === "coverage mode" ? "deep" : "standard"}`,
        ].join("\n"),
      );
      const run = mock(completeRun);
      const configured = options(paths, client(run));
      const { resultsPath } = await runMultiscan(configured);
      const receipts = await results(resultsPath);
      if (legacy) {
        for (const row of receipts) {
          delete row["scanId"];
          delete row["resolvedPaths"];
          delete row["resolvedScope"];
        }
        await writeFile(
          resultsPath,
          receipts.map((r) => JSON.stringify(r) + "\n").join(""),
        );
      }
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 2,
        skipped: 2,
      });
      const destination = receipts[0]!["outputDir"] as string;
      const donor = receipts[1]!["outputDir"] as string;
      await rename(destination, join(paths.root, "original"));
      await cp(donor, destination, { recursive: true });
      const recoverScan = mock(
        rejecting("Rejected bundles must not be resumed"),
      );
      expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
        completed: 2,
        skipped: 1,
        failed: 0,
      });
      expect(run).toHaveBeenCalledTimes(3);
      expect(recoverScan).not.toHaveBeenCalled();
      expect(await artifactBytes(destination)).toEqual(
        await artifactBytes(donor),
      );
      expect((await results(resultsPath)).at(-1)).toMatchObject({
        id: "first",
        attempt: 2,
      });
    },
  );

  test("a swapped sealed scan invalidates only its recipient even without a scan ID in either receipt", async () => {
    const { paths, source } = await repositoryFixture("project", "first");
    await appendFile(paths.input, `second,${source.path},${source.revision}\n`);
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    const { resultsPath } = await runMultiscan(configured);
    const receipts = await results(resultsPath);
    for (const row of receipts) delete row["scanId"];
    await writeFile(resultsPath, jsonLines(receipts) + "\n");
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 2,
      skipped: 2,
    });
    const destination = receipts[0]!["outputDir"] as string;
    const donor = receipts[1]!["outputDir"] as string;
    await rename(destination, join(paths.root, "original"));
    await cp(donor, destination, { recursive: true });
    const recoverScan = mock(rejecting("Rejected bundles must not be resumed"));
    expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
      completed: 2,
      skipped: 1,
      failed: 0,
    });
    expect(run).toHaveBeenCalledTimes(3);
    expect(recoverScan).not.toHaveBeenCalled();
    expect(await artifactBytes(destination)).toEqual(
      await artifactBytes(donor),
    );
    expect((await results(resultsPath)).at(-1)).toMatchObject({
      id: "first",
      attempt: 2,
    });
  });

  test("reuses configured paths after the checkout has been removed", async () => {
    const { paths } = await repositoryFixture("configured");
    const { configured, run } = await sealed(paths, {
      scanOptionsByMode: {
        standard: {
          target: ["src", "./src/", "src/../src/app.ts"],
          excludePaths: ["./generated", "generated"],
        },
      },
    });
    expect(await readdir(join(paths.output, "checkouts"))).toEqual([]);
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 1,
    });
    expect(run).toHaveBeenCalledTimes(1);
  });

  test("recovers a newer sealed attempt at the last safe number after rejecting unsealed output", async () => {
    const { paths, source } = await repositoryFixture("repo");
    const { ledger, scanDir, configured, run } = await sealed(paths);
    await appendFile(join(scanDir, "coverage.json"), "\n");
    const original = await artifactBytes(scanDir);
    const checkout = join(paths.output, "checkouts", "repo");
    await mkdir(checkout);
    await writeFile(join(checkout, "retained"), "Original");
    const attempt = Number.MAX_SAFE_INTEGER;
    const outputDir = join(dirname(scanDir), "attempt-" + attempt);
    await recordFixtureRequest(
      checkout,
      { outputDir, mode: "standard" },
      source.revision,
    );
    await completedScan(outputDir);
    const recoverScan = mock(async (path: string) => ({
      ...(await loadContract(path, { pluginRoot: PLUGIN_ROOT })),
      cost: null,
      threatModelPath: null,
    }));
    expect(await runMultiscan({ ...configured, recoverScan })).toMatchObject({
      completed: 1,
      skipped: 0,
    });
    expect(recoverScan.mock.calls.map(([dir]) => dir)).toEqual([outputDir]);
    expect(run).toHaveBeenCalledTimes(1);
    expect(await artifactBytes(scanDir)).toEqual(original);
    expect(await readFile(join(checkout, "retained"), "utf8")).toBe("Original");
    expect((await results(ledger))[1]).toMatchObject({
      status: "completed",
      attempt,
      outputDir,
    });
  });

  async function useCustomCoverage(scanDir: string) {
    const path = join(scanDir, "coverage.json");
    const coverage = JSON.parse(await readFile(path, "utf8"));
    await writeCompactJson(path, { ...coverage, schemaVersion: "custom-test" });
    await reseal(scanDir);
  }

  test.each(["complete", "running"])(
    "uses the selected plugin to recover a %s scan without a receipt",
    async (status) => {
      const paths = await fixture();
      const source = await repository(paths.root, "custom");
      await writeFile(
        paths.input,
        `id,repository,revision,mode\ncustom,${source.path},${source.revision},deep\n`,
      );
      const plugin = await customPlugin(paths.root, "zip");
      const run = mock(completeRun);
      const commands: string[] = [];
      const flags = ["--mode=deep", "--plugin-path", plugin];
      const bulk = bulkCli(
        paths,
        run,
        flags,
        async (...args): Promise<JsonObject> => {
          const [[command], , , selection] = args;
          const schema = join(
            selection!.pluginPath!,
            "schemas",
            "coverage.schema.json",
          );
          expect(await readFile(schema, "utf8")).toContain("custom-test");
          commands.push(command!);
          return command === "list-scans"
            ? { scans: [scan] }
            : { unavailable: "No saved session" };
        },
      );
      const { summary } = await bulk();
      const [receipt] = await results(summary.resultsPath);
      const scanDir = receipt!["outputDir"] as string;
      const scanId = receipt!["scanId"] as string;
      const scan = {
        scanId,
        scanDir,
        mode: "deep",
        progress: { status },
        cost,
      };
      if (status === "complete") await useCustomCoverage(scanDir);
      await rm(summary.resultsPath);
      expect((await bulk(["--recover"])).summary.completed).toBe(1);
      expect(commands).toEqual(
        status === "complete"
          ? ["list-scans"]
          : ["list-scans", "get-cli-scan-resume"],
      );
      expect(run).toHaveBeenCalledTimes(status === "complete" ? 1 : 2);
      if (status === "complete") {
        const report = join(scanDir, "report.md");
        await rm(summary.resultsPath);
        await rename(report, report + ".saved");
        const damaged = await bulk(["--recover", "--max-attempts", "2"], 2);
        expect(damaged.stderr).toContain("report.md");
        expect(await results(summary.resultsPath)).toMatchObject([
          { status: "failed", attempt: 1, cost, scanId },
        ]);
        await rename(report + ".saved", report);
        expect((await bulk(["--recover"])).summary.completed).toBe(1);
        expect(run).toHaveBeenCalledTimes(1);
      }
      await expectCleanup(paths.output);
    },
  );

  test("resolves the selected ZIP only on replay and cleans up after success or failure", async () => {
    const { paths } = await repositoryFixture("custom");
    const pluginPath = join(paths.root, "selected.zip");
    const { configured, scanDir, run } = await sealed(paths, {
      config: { pluginPath },
    });
    await rename(await customPlugin(paths.root, "zip"), pluginPath);
    await useCustomCoverage(scanDir);
    await expect(
      loadContract(scanDir, { pluginRoot: PLUGIN_ROOT }),
    ).rejects.toThrow();
    expect(await runMultiscan(configured)).toMatchObject({ skipped: 1 });
    await expectCleanup(paths.output);
    await rm(pluginPath);
    await expect(runMultiscan(configured)).rejects.toThrow(
      "Plugin path must be a directory or ZIP",
    );
    expect(run).toHaveBeenCalledTimes(1);
    await expectCleanup(paths.output);
  });

  test.each(["plugin resolution", "contract validation"])(
    "preserves cancellation during %s before creating resume workers",
    async (phase) => {
      const { paths } = await repositoryFixture("cancel");
      const pluginPath = await customPlugin(paths.root, "zip");
      const { ledger, configured } = await sealed(paths, {
        config: { pluginPath },
      });
      using createSecurity = spyOn(configured, "createSecurity");
      const before = await readFile(ledger);
      const reason = new Error("Resume canceled");
      const controller = new AbortController();
      using resolution = spyOn(runtime, "resolvePluginPath");
      using validation = spyOn(contracts, "loadContractWithScanDirectory");
      const extracting = phase === "plugin resolution";
      const stage = extracting ? resolution : validation;
      // ZIP checksum verification reads via ESM. The bundled validator uses CommonJS.
      const files = extracting ? filesystem : commonJsFilesystem;
      const read = files.readFile;
      const schemas: string[] = [];
      using _read = spyOn(files, "readFile").mockImplementation((async (
        ...args: Parameters<typeof read>
      ) => {
        const bytes = await read(...args);
        const name = basename(String(args[0]));
        if (stage.mock.calls.length && name.endsWith(".schema.json")) {
          schemas.push(name);
          controller.abort(reason);
        }
        return bytes;
      }) as typeof read);
      await expect(
        runMultiscan({ ...configured, signal: controller.signal }),
      ).rejects.toBe(reason);
      expect(schemas).toHaveLength(1);
      await expect(stage.mock.results.at(-1)?.value).rejects.toBe(reason);
      expect(resolution.mock.lastCall?.[2]).toBe(controller.signal);
      if (extracting) {
        expect(validation).not.toHaveBeenCalled();
      } else {
        expect(validation.mock.lastCall?.[1].signal).toBe(controller.signal);
      }
      expect(createSecurity).not.toHaveBeenCalled();
      expect(await readFile(ledger)).toEqual(before);
      await expectCleanup(paths.output);
    },
  );

  test.each([
    ["absent", null, "missing", true],
    ["invalid JSON", "{", "valid", false],
    ["invalid schema", '{"type":"bogus"}', "invalid manifest", true],
    ["async schema", '{"$async":true,"type":"object"}', "malformed", false],
  ] as const)(
    "rejects a plugin with %s coverage schema before repairing its output",
    async (_label, schema, problem, recover) => {
      const { paths } = await repositoryFixture("repo");
      const pluginPath = await customPlugin(paths.root, "directory");
      const { scanDir, configured, ledger } = await sealed(paths, {
        config: { pluginPath },
      });
      const before = await readFile(ledger);
      const path = join(pluginPath, "schemas", "coverage.schema.json");
      if (schema === null) await rm(path);
      else await writeFile(path, schema);
      if (problem === "missing") await rm(join(scanDir, "findings.json"));
      if (problem === "malformed")
        await writeFile(join(scanDir, "findings.json"), "{");
      if (problem === "invalid manifest")
        await writeFile(join(scanDir, "scan-manifest.json"), "{}");
      const bytes = await artifactBytes(scanDir);
      const createSecurity = mock(throwing("Unexpected client creation"));
      const resumed = runMultiscan({
        ...configured,
        createSecurity,
        recoverScan: recover ? async () => undefined : undefined,
      });
      await expect(resumed).rejects.toBeInstanceOf(
        contracts.ContractSchemaError,
      );
      await expect(resumed).rejects.toThrow("coverage.schema.json");
      expect(createSecurity).not.toHaveBeenCalled();
      expect(await readFile(ledger)).toEqual(before);
      expect(await readdir(dirname(scanDir))).toEqual(["attempt-1"]);
      expect(await artifactBytes(scanDir)).toEqual(bytes);
      await expectCleanup(paths.output);
    },
  );
});
