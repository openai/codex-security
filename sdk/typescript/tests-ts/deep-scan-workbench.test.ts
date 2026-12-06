import { Database } from "bun:sqlite";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { JsonValue } from "../src/config.js";
import type { CoverageDocument } from "../src/models.js";
import { loadContract } from "../src/contract.js";
import { readReviewState } from "./support/review-state.js";
import { afterEach, expect, test } from "bun:test";
import { workbenchCommand as workbench } from "./support/workbench-command.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runPython } from "./support/python-probe.js";
import { createTemporaryDirectories } from "./support/temporary-directories.js";

const { renderDiscoveryPrompt } = await import(
  new URL(
    "../../../plugins/codex-security/mcp-app/src/deep-scan/templates.ts",
    import.meta.url,
  ).href
);
const temporaryDirectories = createTemporaryDirectories(true);
afterEach(temporaryDirectories.cleanup);
const python = Bun.which("python3") ?? Bun.which("python") ?? "python3";
const thread = ["--thread-id", "synthetic-thread"];

async function workspace() {
  const root = await temporaryDirectories.create("deep-scan-");
  const repository = join(root, "repository");
  const scanDir = join(root, "scan");
  const stateDir = join(root, "state");
  const configDir = join(root, "codex-home", "codex-security");
  await mkdir(configDir, { recursive: true });
  await mkdir(repository);
  await mkdir(scanDir, { mode: 0o700 });
  const command = workbench(python, () => ({
    ...process.env,
    CODEX_HOME: dirname(configDir),
    CODEX_SECURITY_STATE_DIR: stateDir,
  }));
  const source = async (name: string) => {
    const path = join(repository, name);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, "# fixture\n");
  };
  async function register(
    paths: string[] = [],
    userContext?: string,
    maxCostUsd?: number,
  ) {
    const recipe = {
      mode: "deep",
      config: {},
      repository,
      maxCostUsd,
      target: { kind: paths.length ? "paths" : "repository", paths },
    };
    const registration = await command(
      [
        "register-cli-scan",
        "--repository",
        repository,
        "--scan-dir",
        scanDir,
        "--registration-json-stdin",
      ],
      JSON.stringify({ recipe, userContext }),
    );
    const scanId = registration["scanId"] as string;
    const targetId = registration["targetId"] as string;
    const call = (name: string, ...args: string[]) =>
      command([name, "--scan-id", scanId, ...args]);
    const begin = () =>
      call(
        "begin-deep-scan",
        ...thread,
        "--scan-root",
        join(root, "scans"),
        "--workflow-version",
        "deep-scan-mcp/v1",
      );
    const updateRun = (fields: string, ...args: string[]) => {
      using db = new Database(join(stateDir, "workbench.sqlite3"));
      db.run("UPDATE deep_scan_runs SET " + fields + " WHERE scan_id=?", [
        ...args,
        scanId,
      ]);
    };
    return { call, begin, updateRun, scanId, targetId };
  }
  async function artifacts(filename: string, candidates: unknown[]) {
    const discovery = join(scanDir, "artifacts", "02_discovery");
    await mkdir(discovery, { recursive: true });
    const candidateLedgerPath = join(discovery, "candidate_ledger.jsonl");
    const inScopeFilesPath = join(discovery, "in_scope_files.txt");
    const manifestPath = join(scanDir, "coordinator-manifest.json");
    await writeFile(
      candidateLedgerPath,
      candidates.map((c) => JSON.stringify(c) + "\n").join(""),
    );
    await writeFile(inScopeFilesPath, filename + "\n");
    await writeFile(manifestPath, "{}\n");
    return { candidateLedgerPath, inScopeFilesPath, manifestPath };
  }
  return {
    root,
    repository,
    stateDir,
    configDir,
    scanDir,
    command,
    source,
    register,
    artifacts,
    report: () => readFile(join(scanDir, "report.md"), "utf8"),
  };
}

test("registered Deep polls without Python follow the run through cancellation", async () => {
  const { root, stateDir, register } = await workspace();
  const { call, begin, scanId } = await register();
  const withoutPython = workbench(join(root, "missing-python"), stateDir);
  const poll = () =>
    withoutPython(["get-scan", "--scan-id", scanId, "--progress-only"]);
  expect(await poll()).not.toHaveProperty("scan.progress.independentReviews");
  await begin();
  const started = await poll();
  const full = (await call("get-scan"))["scan"] as { progress: JsonValue };
  expect(started).toEqual({ scan: { progress: full.progress } });
  expect(started).toHaveProperty("scan.progress.independentReviews", {
    active: 0,
    completed: 0,
    maximum: 40,
    consolidating: false,
  });
  await call("cancel-scan");
  expect(await poll()).toHaveProperty("scan.progress.status", "canceled");
});

test.each([
  ["large scoped", ["api", "background jobs"], "  --café\r\n\t".repeat(30_000)],
  ["absent", [], undefined],
] as const)(
  "delivers %s instructions from registration to the discovery prompt",
  async (_, paths, userContext) => {
    const f = await workspace();
    const includePaths = paths.length ? paths : ["."];
    for (const path of includePaths) await f.source(path + "/source.py");
    const { call, begin, scanId } = await f.register([...paths], userContext);
    await begin();
    const deepScan = (await call("get-deep-scan", ...thread))[
      "deepScan"
    ] as Record<string, unknown>;
    expect((await call("get-scan"))["scan"]).toMatchObject({
      userContext: userContext ?? null,
      progress: {
        independentReviews: { active: 0, completed: 0, maximum: 40 },
      },
    });
    const prompt = renderDiscoveryPrompt({
      ...deepScan,
      pluginRoot: PLUGIN_ROOT,
      workerLabel: "synthetic-worker",
      subagents: 0,
    });
    const workerContext = JSON.parse(
      /```json\n([\s\S]*?)\n```/u.exec(prompt)![1]!,
    );

    expect(workerContext).toMatchObject({
      scanId,
      includePaths,
      userContext: userContext ?? null,
    });
  },
);

test("target-based begin reads oversized user context from stdin", async () => {
  const f = await workspace();
  await f.source("source.py");
  const userContext = "deep security focus".repeat(4000);
  const run = await f.command(
    [
      "begin-deep-scan",
      ...thread,
      "--target-path",
      f.repository,
      "--scope",
      ".",
      "--user-context-stdin",
      "--scan-root",
      join(f.root, "scans"),
    ],
    userContext,
  );
  expect(run["deepScan"]).toMatchObject({ userContext });
}, 30000);

test("the bundled config command reads an isolated config and reports invalid deadlines", async () => {
  const { root, configDir } = await workspace();
  const codexHome = dirname(configDir);
  const sharedConfig = join(configDir, "config.toml");
  const isolatedConfig = join(root, "config.toml");
  await writeFile(sharedConfig, "[deep_scan]\nworkers = 2\n");
  await writeFile(
    isolatedConfig,
    "[deep_scan]\nworkers = 7\nmax_time_hours = 0.5\n",
  );
  const readConfig = () =>
    runPython(
      python,
      [
        join(PLUGIN_ROOT, "scripts", "deep_scan_config.py"),
        "--available-parallelism",
        "8",
      ],
      {
        env: {
          ...process.env,
          CODEX_HOME: codexHome,
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: isolatedConfig,
        },
      },
    );
  const result = readConfig();
  expect(result.exitCode, new TextDecoder().decode(result.stderr)).toBe(0);
  expect(JSON.parse(new TextDecoder().decode(result.stdout))).toMatchObject({
    workers: 7,
    maxTimeHours: 0.5,
  });

  await writeFile(isolatedConfig, "[deep_scan]\nmax_time_hours = 96.5\n");
  const invalid = readConfig();
  expect(invalid.exitCode).not.toBe(0);
  expect(new TextDecoder().decode(invalid.stderr)).toContain(
    "deep_scan.max_time_hours must be a positive finite number no greater than 96",
  );
});

const sourcePath = "src/source.py";
const evidencePath = "shared/support.py";
const priorWork = [
  {
    id: "pending",
    candidateId: "pending",
    reason: "Previously deferred validation",
    paths: [sourcePath],
  },
  {
    id: "deferred",
    candidateId: "deferred",
    reason: "Existing policy uncertainty",
    paths: [sourcePath],
  },
];

test.each(["scoped_path", "repository"] as const)(
  "retains unresolved %s candidates when cost ends a saturated scan",
  async (strategy) => {
    const scoped = strategy === "scoped_path";
    const f = await workspace();
    await f.source(sourcePath);
    await f.source(evidencePath);
    const { call, begin, updateRun, targetId } = await f.register(
      scoped ? ["src"] : [],
      undefined,
      10,
    );
    await begin();
    const locations = [
      { path: sourcePath, start_line: 1, end_line: 1, role: "sink" },
    ];
    if (scoped)
      locations.push({
        path: evidencePath,
        start_line: 1,
        end_line: 1,
        role: "evidence",
      });
    const candidate = (id: string) => ({
      candidate_id: id,
      summary: "Review " + id,
      locations,
      cwe_ids: ["CWE-862"],
      evidence: "The request reaches a protected handler.",
    });
    const ignored = { decision: "ignore" };
    const { manifestPath } = await f.artifacts(sourcePath, [
      candidate("pending"),
      { ...candidate("suppressed"), validation: { disposition: "suppressed" } },
      {
        ...candidate("inapplicable"),
        validation: { disposition: "not_applicable" },
      },
      {
        ...candidate("ignored"),
        validation: { disposition: "reportable" },
        attack_path: ignored,
      },
      {
        ...candidate("deferred"),
        validation: {
          disposition: "deferred",
          remaining_uncertainty: "Runtime policy unavailable.",
        },
        attack_path: ignored,
      },
    ]);
    updateRun(
      "status='succeeded', phase='terminal', terminal_reason='saturated', manifest_path=?",
      manifestPath,
    );
    if (!scoped)
      await writeBoundedScanArtifacts(f.scanDir, targetId, priorWork);
    const warning =
      "Scan stopped: estimated cost $10.08 exceeded the $10.00 limit.";
    const scan = (
      await call(
        "complete-budget-exhausted-scan",
        "--cost-json",
        JSON.stringify({
          model: "gpt-5.6-sol",
          inputTokens: 1000,
          cachedInputTokens: 0,
          cacheWriteInputTokens: 0,
          outputTokens: 100,
          estimatedUsd: 10.08,
        }),
        "--message",
        warning,
      )
    )["scan"];
    expect(scan).toMatchObject({
      progress: { status: "complete" },
      warnings: expect.arrayContaining([warning]),
    });
    const json = async (name: string) =>
      JSON.parse(await readFile(join(f.scanDir, name), "utf8"));
    expect((await json("findings.json")).findings).toEqual([]);
    expect((await json("scan-manifest.json")).scan.scope.includePaths).toEqual(
      scoped ? ["src"] : ["."],
    );
    const { surfaces, deferred } = await readReviewState(f.scanDir);
    const dispositions = Object.fromEntries(
      surfaces.map(({ id, disposition }) => [id, disposition]),
    );
    expect(dispositions).toMatchObject({
      "candidate-suppressed": "rejected",
      "candidate-inapplicable": "not_applicable",
      "candidate-ignored": "rejected",
    });
    if (scoped) {
      expect(dispositions).toMatchObject({
        "candidate-pending": "needs_follow_up",
        "candidate-deferred": "needs_follow_up",
      });
      const paths = [sourcePath, evidencePath];
      expect(deferred).toEqual([
        expect.objectContaining({
          id: "pending",
          paths,
          reason: expect.stringContaining("Review pending"),
        }),
        expect.objectContaining({
          id: "deferred",
          paths,
          reason: expect.stringContaining("Review deferred"),
        }),
      ]);
    } else {
      expect(deferred).toEqual([
        ...priorWork,
        {
          id: "scan-cost-limit",
          reason:
            "Validation was deferred because the scan reached its cost limit.",
        },
      ]);
    }
    expect(await f.report()).toContain("No findings were reported.");
  },
);

test("only a finished discovery with an expired deadline can publish an empty bounded report", async () => {
  const f = await workspace();
  await f.source("source.py");
  await writeFile(
    join(f.configDir, "config.toml"),
    "[deep_scan]\nworkers=1\nmax_time_hours=0.5\n",
  );
  const { call, begin, updateRun, targetId } = await f.register();
  const complete = () => call("complete-scan");
  await expect(complete()).rejects.toThrow(
    "orchestration must finish and persist its manifest",
  );
  const begun = await begin();
  expect(begun["deepScan"]).toMatchObject({
    status: "running",
    canonicalArtifacts: null,
    config: { maxTimeHours: 0.5 },
  });
  const { manifestPath, ...canonicalArtifacts } = await f.artifacts(
    "source.py",
    [],
  );
  updateRun("created_at='2000-01-01T00:00:00+00:00'");
  const capped = await call(
    "finish-deep-scan",
    "--terminal-reason",
    "capped",
    "--manifest-path",
    manifestPath,
  );
  expect(capped["deepScan"]).toMatchObject({
    status: "succeeded",
    terminalReason: "capped",
    completionSequence: 0,
    workers: [],
    canonicalArtifacts,
  });
  expect(await readFile(canonicalArtifacts.candidateLedgerPath, "utf8")).toBe(
    "",
  );
  const reason =
    "The configured discovery time limit elapsed before any source review completed.";
  const deferred = [{ id: "source-review", reason }];
  await writeBoundedScanArtifacts(f.scanDir, targetId, deferred);
  expect((await complete())["scan"]).toMatchObject({
    progress: { status: "complete" },
    findings: [],
  });
  expect((await readReviewState(f.scanDir)).deferred).toEqual(deferred);
  expect(
    (await loadContract(f.scanDir, { pluginRoot: PLUGIN_ROOT })).mode,
  ).toBe("deep_repository");
  const report = await f.report();
  expect(report).toContain("No findings were reported.");
  expect(report).toContain(reason);
});

function writeBoundedScanArtifacts(
  scanDir: string,
  targetId: string,
  deferred: CoverageDocument["deferred"],
) {
  return Promise.all([
    writeFile(
      join(scanDir, "scan-manifest.json"),
      JSON.stringify({
        scan: {
          target: {
            kind: "directory_snapshot",
            targetId,
            displayName: "repository",
          },
          scope: { limitations: [] },
        },
      }),
    ),
    writeFile(join(scanDir, "findings.json"), JSON.stringify({ findings: [] })),
    writeFile(
      join(scanDir, "coverage.json"),
      JSON.stringify({
        inventoryStrategy: "repository",
        surfaces: [],
        explicitExclusions: [],
        deferred,
      }),
    ),
  ]);
}
