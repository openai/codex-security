import {
  mkdir,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { afterEach, expect, test } from "bun:test";
import {
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";
import { copyRegisteredDraft } from "./support/workbench-fixtures.js";
import { copyCompletedScanFixture } from "./plugin-root.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { readJson, writeJson } from "./support/json.js";
import { main } from "../src/cli.js";
import { ScanInterruptedError } from "../src/errors.js";
import { dependencies, fakeSecurity } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-scan-recovery-",
);

async function workspace() {
  const root = await temporaryDirectory();
  const repository = join(root, "répository-日本語");
  const stateDir = join(root, "state");
  const scanDir = join(root, "scan");
  const source = join(repository, "src", "extract.py");
  await mkdir(join(repository, "src"), { recursive: true });
  await writeFile(source, "# fixture\n");
  return {
    repository,
    stateDir,
    scanDir,
    source,
    workbench: workbenchCommand(stateDir),
  };
}

async function startDraftScan() {
  const f = await workspace();
  const { repository, scanDir, workbench } = f;
  await mkdir(scanDir, { mode: 0o700 });
  const args = scanRegistrationArguments(repository, scanDir);
  const registration = await workbench(
    [...args.slice(0, -2), "--recipe-json-stdin"],
    args.at(-1),
  );
  const scanId = registration["scanId"] as string;
  await copyRegisteredDraft(scanDir, scanId);
  const run = (command: string, ...args: string[]) =>
    workbench([command, "--scan-id", scanId, ...args]);
  return { ...f, scanId, run };
}

test("preserves recorded artifact paths when archiving a completed scan", async () => {
  const fixture = await startDraftScan();
  expect((await fixture.run("get-scan-recipe"))["recipe"]).toMatchObject({
    repository: fixture.repository,
  });
  await fixture.run("complete-scan");
  const { scanDir, scanId } = fixture;
  using database = new Database(join(fixture.stateDir, "workbench.sqlite3"));
  // Older scans also registered the coverage document as an artifact.
  database
    .query(
      "INSERT OR IGNORE INTO scan_artifacts (scan_id, kind, path, created_at) VALUES (?, 'coverage', ?, CURRENT_TIMESTAMP)",
    )
    .run(scanId, join(scanDir, "coverage.json"));
  const archived = scanDir + ".previous-fixture";
  await rename(scanDir, archived);
  await mkdir(scanDir, { mode: 0o700 });
  const registration = [
    ...scanRegistrationArguments(fixture.repository, scanDir),
    "--archive-existing",
  ];

  const refusesReuse = () =>
    expect(fixture.workbench(registration)).rejects.toThrow(archived);
  await refusesReuse();
  const manifest = join(archived, "scan-manifest.json");
  const original = await readFile(manifest);
  await rm(manifest);
  await refusesReuse();
  await writeFile(manifest, "{}");
  await refusesReuse();
  await writeFile(manifest, original);
  expect(await readdir(scanDir)).toEqual([]);
  await fixture.workbench([...registration, "--archived-scan-dir", archived]);
  expect(
    database.query("SELECT scan_dir FROM scans WHERE id = ?").get(scanId),
  ).toEqual({
    scan_dir: archived,
  });
  expect(
    database
      .query(
        "SELECT kind, path FROM scan_artifacts WHERE scan_id = ? ORDER BY kind",
      )
      .all(scanId),
  ).toEqual([
    { kind: "coverage", path: join(archived, "coverage.json") },
    { kind: "findings", path: join(archived, "findings.json") },
    { kind: "manifest", path: join(archived, "scan-manifest.json") },
    { kind: "markdownReport", path: join(archived, "report.md") },
  ]);
});

test("--archive-existing reuses an output directory after its results were deleted", async () => {
  const fixture = await startDraftScan();
  await fixture.run("complete-scan");
  const { repository, scanDir, scanId, workbench } = fixture;
  await rm(scanDir, { recursive: true });
  await copyCompletedScanFixture(scanDir + ".previous-other", "completed-scan");
  await mkdir(scanDir + ".previous-notes", { mode: 0o700 });
  await mkdir(scanDir, { mode: 0o700 });

  const args = scanRegistrationArguments(repository, scanDir);
  await expect(workbench(args)).rejects.toThrow("--archive-existing");
  const next = await workbench([...args, "--archive-existing"]);
  const archived = next["archivedScanDir"] as string;
  expect(await readdir(archived)).toEqual([]);
  const { scans } = await workbench(["list-scans"]);
  expect(scans).toEqual([
    expect.objectContaining({ scanId: next["scanId"], scanDir }),
    expect.objectContaining({ scanId, scanDir: archived }),
  ]);
});

test("failed scan, rerun and resume expose sealed results through the requested output format", async () => {
  const f = await startDraftScan();
  const message = "Synthetic scanner failure";
  const error = { code: "SCAN_FAILED", message };
  const run = async (
    command: "scan" | "rerun" | "resume",
    ...flags: string[]
  ) => {
    const recipe = {
      repository: f.repository,
      target: { kind: "repository", paths: [] },
      mode: command === "resume" ? "deep" : "standard",
      config: {},
    };
    const deps = dependencies({
      currentDirectory: f.repository,
      onWorkbench: () => ({ scanId: f.scanId, scanDir: f.scanDir, recipe }),
    });
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        options?.onScanRegistered?.(f);
        if (command === "resume")
          throw new ScanInterruptedError(message, f.scanDir);
        throw new Error(message);
      });
    const args = command === "scan" ? ["scan"] : ["scans", command, f.scanId];
    const cli = createCliTest(main);
    expect(await cli.runCli([...args, ...flags], deps)).toBe(2);
    expect(cli.stderr.text()).toContain(message);
    return JSON.parse(cli.stdout.text());
  };
  await f.run("fail-scan", "--message", message);
  const full = await run("scan", "--json", "--full-output");
  expect(full).toMatchObject({
    ok: false,
    error,
    data: {
      manifest: { scan: { id: f.scanId, status: "failed" } },
      scanDir: f.scanDir,
      reportPath: join(f.scanDir, "report.md"),
      review: { excludedPaths: [] },
    },
  });
  expect(full.data).not.toHaveProperty("turn");
  expect(full.data.findings.findings).toHaveLength(1);
  const resume = await run("resume", "--format", "jsonl", "--full-output");
  expect(resume.data).toEqual(full.data);
  const filtered = await run(
    "rerun",
    "--json",
    "--full-output",
    "--filter-output",
    "findings.findings",
  );
  expect(filtered.data).toEqual({
    findings: { findings: full.data.findings.findings },
  });
  expect(await run("scan", "--json")).toEqual({ status: "failed", ...error });
});

test("failed scans never attach unsealed, unregistered, mismatched or tampered output", async () => {
  const f = await startDraftScan();
  const message = "Synthetic scanner failure";
  const check = async (scanId?: string) => {
    const deps = dependencies({ currentDirectory: f.repository });
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        options?.onOutputDirReady?.(f.scanDir);
        if (scanId) options?.onScanRegistered?.({ ...f, scanId });
        throw new Error(message);
      });
    const cli = createCliTest(main);
    expect(await cli.runCli(["scan", "--json", "--full-output"], deps)).toBe(2);
    const envelope = JSON.parse(cli.stdout.text());
    expect(envelope).toMatchObject({
      ok: false,
      error: { code: "SCAN_FAILED", message },
    });
    expect(envelope).not.toHaveProperty("data");
  };
  await check(f.scanId);
  await f.run("fail-scan", "--message", message);
  await check();
  await check("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
  await writeFile(join(f.scanDir, "findings.json"), "invalid");
  await check(f.scanId);
});

test("rejoins a headless scan after its stdin context is cleared", async () => {
  const fixture = await workspace();
  const threadId = "context-rejoin-regression";
  const originalContext = "original security focus".repeat(3_000);
  const startArguments = [
    "start-headless-standard-scan",
    "--thread-id",
    threadId,
    "--target-path",
    fixture.repository,
    "--scope",
    ".",
    "--user-context-stdin",
  ];
  const created = await fixture.workbench(startArguments, originalContext);
  const scan = created["scan"] as {
    scanId: string;
    handoffClaimToken: string;
    userContext: string;
  };

  expect(scan.userContext).toBe(originalContext);

  const updated = await fixture.workbench(
    [
      "update-scan-context",
      "--scan-id",
      scan.scanId,
      "--user-context-stdin",
      "--thread-id",
      threadId,
      "--claim-token",
      scan.handoffClaimToken,
    ],
    "",
  );
  expect(updated["scan"]).toMatchObject({
    scanId: scan.scanId,
    userContext: null,
  });
  expect(updated["workspace"]).toMatchObject({
    userContext: null,
  });

  const retried = await fixture.workbench(startArguments, originalContext);
  expect(retried["startDisposition"]).toBe("joined");
  expect(retried["scan"]).toMatchObject({
    scanId: scan.scanId,
    userContext: null,
  });
}, 30_000);
test.each([
  ["unavailable", undefined],
  [
    "worker-inclusive",
    {
      coverage: "complete",
      source: "codex_rollout",
      threadCount: 3,
      inputTokens: 5_000,
      cachedInputTokens: 400,
      cacheWriteInputTokens: 0,
      outputTokens: 120,
      reasoningOutputTokens: 20,
      totalTokens: 5_120,
    },
  ],
] as const)(
  "reconciles authoritative scan cost without replacing %s usage or sealed artifacts",

  async (_scenario, usage) => {
    const f = await startDraftScan();
    const complete = (value: unknown) =>
      f.run("complete-scan", "--cost-json", JSON.stringify(value));
    const first = await (usage ? complete({ usage }) : f.run("complete-scan"));
    const initial = first["scan"] as { usage: unknown };
    expect(initial.usage).toEqual(
      usage ?? expect.objectContaining({ coverage: "unavailable" }),
    );
    expect(initial).not.toHaveProperty("cost");
    const snapshot = () =>
      Promise.all(
        ["scan-manifest.json", "findings.json", "report.md"].map((name) =>
          readFile(join(f.scanDir, name)),
        ),
      );
    const artifacts = await snapshot();
    const cost = {
      model: "gpt-5.6-sol",
      inputTokens: 1_250,
      cachedInputTokens: 200,
      cacheWriteInputTokens: 0,
      outputTokens: 30,
      estimatedUsd: 0.00625,
    };

    const expected = {
      progress: { status: "complete" },
      usage: initial.usage,
      cost,
    };
    expect((await complete(cost))["scan"]).toMatchObject(expected);
    expect((await f.run("get-scan"))["scan"]).toMatchObject(expected);
    expect(await snapshot()).toEqual(artifacts);
  },
);

test("prepared drift and missing writeup warnings survive restoring the source before completion", async () => {
  const f = await startDraftScan();
  const original = await readFile(f.source);
  await writeFile(f.source, "changed");
  const path = join(f.scanDir, "findings.json");
  const document = await readJson<{ findings: { writeup?: unknown }[] }>(path);
  document.findings[0]!.writeup = { reportPath: "findings/missing/missing.md" };
  await writeJson(path, document);
  const targetWarnings = [
    expect.stringContaining("Directory contents changed"),
  ];
  const warnings = expect.arrayContaining([
    ...targetWarnings,
    expect.stringContaining("Skipped missing writeup for finding 1"),
  ]);
  expect(await f.run("prepare-scan-completion")).toMatchObject({
    targetWarnings,
    scan: { warnings },
  });
  expect(
    (await readJson<typeof document>(path)).findings[0],
  ).not.toHaveProperty("writeup");
  await writeFile(f.source, original);
  const expected = {
    progress: { status: "complete" },
    findingCount: 1,
    warnings,
  };
  for (let attempt = 0; attempt < 2; attempt++) {
    const completed = await f.run("complete-scan");
    expect(completed["targetWarnings"]).toEqual(targetWarnings);
    expect(completed["scan"]).toMatchObject(expected);
  }
  expect((await f.run("get-scan"))["scan"]).toMatchObject(expected);
});

test("a failed prepare allows correction and completion of the same scan", async () => {
  const f = await startDraftScan();
  const path = join(f.scanDir, "coverage.json");
  const valid = await readJson<Record<string, unknown>>(path);
  await writeJson(path, { ...valid, inventoryStrategy: "" });
  await expect(f.run("prepare-scan-completion")).rejects.toThrow(
    "inventoryStrategy",
  );
  expect((await f.run("get-scan"))["scan"]).toMatchObject({
    progress: { status: "running" },
  });
  await writeJson(path, valid);
  expect((await f.run("complete-scan"))["scan"]).toMatchObject({
    progress: { status: "complete" },
    findingCount: 1,
  });
});
