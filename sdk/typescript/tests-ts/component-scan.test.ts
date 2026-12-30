import { Thread } from "@openai/codex-sdk";
import * as cyberAccess from "../src/scan-cyber-access.js";
import { requestMetadata } from "./support/request-metadata.js";
import { codexWithRun, recordingCodex } from "./support/codex.js";
import { createCliTest } from "./support/cli-run.js";
import { nodeCommand } from "./support/shell.js";
import { commit, git } from "./support/multiscan.js";
import { resolving } from "./support/promises.js";
import { ok } from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdir,
  readFile,
  readdir,
  realpath,
  rename,
  stat,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, dirname, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, expect, spyOn, test, mock } from "bun:test";
import { parse as parseToml } from "smol-toml";
import type { ScanOptions } from "../src/api.js";
import { writeThreatModel } from "../src/artifact-export.js";
import { main } from "../src/cli.js";
import {
  componentPlanningBatches,
  normalizeComponentPlan,
  planComponents,
  type ComponentPlan,
  type ComponentPlanningOptions,
} from "../src/component-plan.js";
import {
  resumeComponentMatching,
  runComponentScans,
  type ComponentReceipt,
  type ComponentScanEvent,
  type ComponentScanResult,
  type ComponentScanOptions,
} from "../src/component-scan.js";
import { formatUsd } from "../src/cost-model.js";
import * as deepScan from "../src/deep-scan.js";
import { ScanCostLimitExceededError } from "../src/errors.js";
import type {
  Finding,
  FindingsDocument,
  SeverityLevel,
} from "../src/models.js";
import { ScanResult } from "../src/result.js";
import { measurementFromUsage } from "../src/scan-measurement.js";
import * as runtime from "../src/runtime.js";
import {
  normalizeScanScope,
  normalizeTarget,
  nullIfMissingFile,
} from "../src/targets.js";
import {
  matchScanFindings,
  type ScanComparisonInput,
  type ScanComparisonOptions,
  type ScanComparisonResult,
} from "../src/scan-comparison.js";
import {
  dependencies,
  fakePreflight,
  fakeResult,
  FakeSignals,
} from "./cli-fixtures.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { readJson, readJsonLines, writeJson } from "./support/json.js";
import {
  buildNodeModule,
  runTestInSubprocess,
} from "./support/test-subprocess.js";
import { rejecting, throwing } from "./support/errors.js";
import { mockWorkbench, TestClient } from "./support/api-client.js";
import { preparedRuntime } from "./support/api-events.js";

const temporaryDirectory = useTestDirectory(afterEach, "component-scan-");
const components: ComponentPlan["components"] = [
  { name: "API", paths: ["apps/api"] },
  { name: "Web", paths: ["apps/web"] },
  { name: "Shared", paths: ["shared"] },
];
const noMatches: ScanComparisonResult = { matches: [], uncertain: [] };
type Fixture = Awaited<ReturnType<typeof fixture>>;

const repositoryFiles = [
  "package.json",
  "apps/api/app.ts",
  "apps/web/app.ts",
  "shared/util.ts",
];

async function fixture() {
  const root = await temporaryDirectory();
  const repository = join(root, "repo");
  for (const file of repositoryFiles) {
    await mkdir(dirname(join(repository, file)), { recursive: true });
    await writeFile(join(repository, file), "{}\n");
  }
  return { root, repository, outputDir: join(root, "results") };
}

const pair = components.slice(0, 2);
const nativeModelCatalog = fileURLToPath(
  new URL("./fixtures/native-skill-model-catalog.json", import.meta.url),
);
const measurement = {
  coverage: "partial" as const,
  cost: null,
  observedAt: "2026-10-01T00:00:00.000Z",
  threadCount: 1,
  missingThreadCount: 1,
  usage: {
    input_tokens: 100,
    cached_input_tokens: 10,
    cache_write_input_tokens: 0,
    cache_write_input_tokens_reported: false,
    output_tokens: 20,
    reasoning_output_tokens: 0,
    total_tokens: 120,
  },
};
type ComponentFindings = Parameters<typeof resumeComponentMatching>[0] & {
  deduplication: ScanComparisonResult;
};

function groups(saved: Pick<ComponentFindings, "findings">) {
  return saved.findings.map(({ sources }) =>
    sources.map(({ occurrenceId }) => occurrenceId),
  );
}

const readSummary = readJson<
  ComponentScanResult & {
    attemptId: string;
    components: ComponentReceipt[];
  }
>;
const readFindings = readJson<ComponentFindings>;

function finding(
  id: string,
  level: SeverityLevel = "high",
  fingerprint = id,
): Finding {
  return {
    findingId: fingerprint,
    occurrenceId: id,
    fingerprints: { algorithm: "codex-security/v1", primary: fingerprint },
    title: id,
    severity: { level },
  } as Finding;
}

function scope(repository: string, options: ScanOptions): string {
  return String(
    (options.target as string[]).map((path) =>
      relative(repository, path).split(sep).join("/"),
    ),
  );
}

async function completed(
  repository: string,
  options: ScanOptions,
  findings = [finding(scope(repository, options))],
  coverage?: "complete" | "partial",
  threatModelPath: string | null = null,
) {
  const original = fakeResult([], coverage);
  const scanId = scope(repository, options);
  original.manifest.scan.id = scanId;
  original.findings.scanId = scanId;
  original.findings.findings = findings;
  const result = new ScanResult({
    ...original,
    scanDir: options.outputDir!,
    threadId: scanId,
    sarifPath: null,
    threatModelPath,
  });
  await mkdir(result.scanDir, { recursive: true });
  await writeJson(join(result.scanDir, "findings.json"), result.findings);
  await writeFile(join(result.scanDir, "report.md"), "Original report");
  return result;
}

function client(
  run: (
    repository: string,
    options: ScanOptions,
  ) => Promise<ScanResult> = completed,
  close = async () => {},
) {
  return () => ({
    ...dependencies().createSecurity({}),
    run: async (repository: string, options: ScanOptions = {}) =>
      run(repository, options),
    preflight: async (repository: string) => fakePreflight(repository),
    close,
  });
}

function scan(paths: Fixture, options: Partial<ComponentScanOptions> = {}) {
  return runComponentScans({
    ...paths,
    components,
    workers: 1,
    createSecurity: client(),
    matchFindings: async () => noMatches,
    ...options,
  });
}

async function scanBatches(
  paths: Fixture,
  batches: Record<"apps/api" | "apps/web" | "shared", Finding[]>,
  options: Partial<ComponentScanOptions>,
) {
  const requested: string[] = [];
  const byScope = new Map(Object.entries(batches));
  const summary = await scan(paths, {
    ...options,
    createSecurity: client((repository, options) => {
      const target = scope(repository, options);
      requested.push(target);
      const findings = byScope.get(target);
      ok(findings);
      return completed(repository, options, findings);
    }),
  });
  expect(requested.sort()).toEqual(Object.keys(batches).sort());
  return summary;
}

async function cli(
  paths: Fixture,
  args: string[],
  overrides: Partial<ReturnType<typeof dependencies>> = {},
  tty = false,
) {
  const { stdout, stderr, runCli } = createCliTest(main, { stderr: tty });

  const code = await runCli(
    [
      "scan-components",
      paths.repository,
      "--output-dir",
      paths.outputDir,
      ...args,
      "--json",
    ],
    { ...dependencies({ currentDirectory: paths.root }), ...overrides },
  );
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

function fakeCodex(
  response: () => unknown,
): NonNullable<ComponentPlanningOptions["codex"]> {
  return codexWithRun(async () => ({
    finalResponse: JSON.stringify(await response()),
  }));
}

async function scopedInventory(
  paths: Fixture,
  scopes: string | readonly string[],
  excludePaths: readonly string[] = [],
) {
  const scopesFile = join(paths.root, "scopes.json");
  const output = join(paths.root, "scoped-source-input.jsonl");
  await writeJson(scopesFile, typeof scopes === "string" ? [scopes] : scopes);
  execFileSync(
    nodeCommand().command,
    [
      join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
      "make-repo-scope-input",
      "--repo",
      paths.repository,
      "--scopes-file",
      scopesFile,
      "--out",
      output,
    ],
    {
      env: {
        ...process.env,
        CODEX_SECURITY_EXCLUDE_PATHS: JSON.stringify(excludePaths),
      },
    },
  );
  const rows = await readJsonLines<{ path: string }>(output);
  return rows.map(({ path }) => path);
}

function matcher(
  response: (
    input: ScanComparisonInput,
    options: ScanComparisonOptions,
  ) => unknown,
): typeof matchScanFindings {
  return async (input, options = {}) =>
    matchScanFindings(input, {
      ...options,
      codex: fakeCodex(() => response(input, options)),
    });
}

function match(
  beforeOccurrenceIds: string[],
  afterOccurrenceIds: string[],
): ScanComparisonResult["matches"][number] {
  return {
    beforeOccurrenceIds,
    afterOccurrenceIds,
    confidence: "high",
    reason: "Same root cause and remediation.",
  };
}

function uncertain(
  beforeOccurrenceId: string,
  afterOccurrenceId: string,
): ScanComparisonResult["uncertain"][number] {
  return {
    beforeOccurrenceId,
    afterOccurrenceId,
    reason: "Possibly independent controls.",
  };
}

test("keeps partial component costs out of receipt totals", async () => {
  const paths = await fixture();
  const cost = fakeResult([], "complete", measurement.usage).cost!;
  const partial = { ...measurement, cost };
  const complete = {
    ...partial,
    coverage: "complete" as const,
    missingThreadCount: 0,
  };
  const summary = await scan(paths, {
    createSecurity: client(async (repository, options) => {
      options.onMeasurement?.(complete);
      const path = scope(repository, options);
      if (path !== "shared") options.onMeasurement?.(partial);
      if (path === "apps/web") throw new Error("Synthetic component failure");
      return new ScanResult({
        ...(await completed(repository, options, [])),
        recordedCost: cost,
      });
    }),
  });
  const saved = await readSummary(summary.summaryPath!);
  expect(saved.components).toMatchObject([
    { status: "completed", measurement: partial },
    { status: "failed", measurement: partial },
    { status: "completed", measurement: complete, cost },
  ]);
  expect(saved.components[0]?.cost).toBeUndefined();
  expect(saved.components[1]?.cost).toBeUndefined();
});

test("keeps a lower final reading separate from the component budget stop", async () => {
  const reading = (tokens: number) =>
    measurementFromUsage(
      { input_tokens: tokens, output_tokens: 0, cache_write_input_tokens: 0 },
      "gpt-5.6-sol",
    );
  const stop = reading(2_000);
  const lower = reading(1_000);
  const maxCostUsd = reading(1_500).cost!.estimatedUsd;
  const summary = await scan(await fixture(), {
    components: pair,
    scanOptions: { maxCostUsd },
    createSecurity: client(async (repository, options) => {
      const confirmed = scope(repository, options) === "apps/web";
      options.onMeasurement?.(stop);
      if (!confirmed) options.onMeasurement?.(lower);
      throw new ScanCostLimitExceededError(
        options.maxCostUsd!,
        stop.cost!,
        options.outputDir!,
        confirmed,
      );
    }),
  });
  const saved = await readSummary(summary.summaryPath!);
  expect(saved.components).toMatchObject([
    { status: "failed", measurement: lower },
    { status: "failed", measurement: stop, cost: stop.cost },
  ]);
  expect(saved.components[0]?.cost).toBeUndefined();
});

test("retains component models and failed usage without a scan event observer", async () => {
  const paths = await fixture();
  git(paths.repository, "init", "-q");
  const observe = mock(throwing("optional measurement observer"));
  const summary = await scan(paths, {
    components: pair,
    scanOptions: { onMeasurement: observe },
    createSecurity: client(async (repository, options) => {
      await mkdir(options.outputDir!, { recursive: true });
      const failed = scope(repository, options).includes("web");
      await writeFile(
        join(options.outputDir!, failed ? "THREAT_MODEL.md" : "threatmodel.md"),
        `# Model\n\nScope: ${scope(repository, options)}\n`,
      );
      if (failed) {
        options.onScanRegistered?.({
          scanId: "failed-scan",
          scanDir: options.outputDir!,
        });
        options.onMeasurement?.(measurement);
        throw new Error("Synthetic component failure");
      }
      return completed(
        repository,
        options,
        [],
        "complete",
        join(options.outputDir!, "threatmodel.md"),
      );
    }),
  });
  const saved = await readSummary(summary.summaryPath!);
  expect(observe).toHaveBeenCalledWith(measurement);
  expect(saved.components[1]).toMatchObject({
    status: "failed",
    outcome: "failed",
    scanId: "failed-scan",
    measurement,
    error: "Synthetic component failure",
  });
  const report = await readFile(summary.reportPath!, "utf8");
  for (const [index, scope] of ["apps/api", "apps/web"].entries()) {
    const filename = index === 0 ? "threatmodel.md" : "THREAT_MODEL.md";
    const expected = join(paths.outputDir, `component-${index + 1}`, filename);
    expect(saved.components[index]?.threatModelPath).toBe(expected);
    expect(await readFile(expected, "utf8")).toContain(scope);
    expect(report).toContain(`./component-${index + 1}/${filename}`);
  }
  expect(summary).toMatchObject({ completed: 1, failed: 1 });
});

test("omits a failed component's stale model link while retaining its model", async () => {
  const paths = await fixture();
  git(paths.repository, "init", "-q");
  const summary = await scan(paths, {
    components: components.slice(0, 1),
    createSecurity: client(async (_repository, options) => {
      const directory = options.outputDir!;
      await mkdir(directory, { recursive: true });
      const manifest = {
        documentType: "codex-security.policy-draft",
        status: "threat_model_ready",
        threatModel: { format: "markdown", content: "# Earlier model\n" },
      };
      const path = join(directory, "policy-draft.json");
      await writeJson(path, manifest);
      await writeThreatModel(directory);
      manifest.threatModel.content = "# Updated model\n";
      await writeJson(path, manifest);
      throw new Error("Synthetic component failure after checkpoint");
    }),
  });
  const saved = await readSummary(summary.summaryPath!);
  expect(saved.components[0]).not.toHaveProperty("threatModelPath");
  expect(
    await readJson(join(paths.outputDir, "component-1", "policy-draft.json")),
  ).toHaveProperty("threatModel.content", "# Updated model\n");
  expect(await readFile(summary.reportPath!, "utf8")).not.toContain(
    "[Threat model]",
  );
});

test.each([
  [9, 2],
  [3, 1],
  [0.0024, 0.0008],
  [2.4e-9, 8e-10],
  // A limit just below 27 nanodollars must not allow three 9-nanodollar scans.
  [2.6999999999999997e-8, 8.999999999999998e-9],
])(
  "divides a $%p budget across concurrent components",
  async (total, expected) => {
    const paths = await fixture();
    const config = join(paths.root, "settings.yaml");
    await writeFile(config, "scan:\n  owner_suggestions: true\n");
    const matchFindings = mock(rejecting("unexpected unmetered model call"));
    const { code, stderr, stdout } = await cli(
      paths,
      [
        ...components.flatMap(({ paths }) => ["--component", paths[0]!]),
        "--config",
        config,
        "--workers",
        "3",
        "--max-cost",
        "2",
        "--max-total-cost",
        String(total),
      ],
      {
        createSecurity: client(async (repository, options) => {
          expect(options.maxCostUsd).toBe(expected);
          expect(options.skipFindingMatching).toBe(true);
          expect(options.ownerSuggestions).toBe(false);
          return completed(repository, options);
        }),
        matchFindings,
      },
    );
    expect(code).toBe(0);
    expect(JSON.parse(stdout)).toMatchObject({
      completed: 3,
      findingCount: 3,
      deduplication: { status: "skipped" },
    });
    expect(stderr).toContain(`${formatUsd(expected)} per component`);
    expect(matchFindings).not.toHaveBeenCalled();
  },
);

test("resumes skipped matching from saved findings without repeating scans", async () => {
  const paths = await fixture();
  const run = mock(completed);
  const summary = await scan(paths, {
    maxTotalCostUsd: 9,
    createSecurity: client(run),
    matchFindings: rejecting("unmetered call"),
  });
  const saved = await readFindings(summary.findingsPath!);
  const { repository } = paths;
  const retry = () =>
    resumeComponentMatching(saved, {
      repository,
      matchFindings: rejecting("unavailable"),
    });
  await expect(retry()).rejects.toThrow("unavailable");
  const result = await resumeComponentMatching(saved, {
    repository,
    matchFindings: matcher(({ after }, options) => {
      expect(options.componentRepository).toBe(repository);
      return after[0]!.occurrenceId === "apps/web"
        ? { matches: [match(["apps/api"], ["apps/web"])], uncertain: [] }
        : { matches: [], uncertain: [uncertain("apps/web", "shared")] };
    }),
  });
  expect(groups(result)).toEqual([["apps/api", "apps/web"], ["shared"]]);
  expect(result.uncertain).toEqual([
    uncertain("apps/api", "shared"),
    uncertain("apps/web", "shared"),
  ]);
  expect(run).toHaveBeenCalledTimes(3);
  expect(saved).toEqual(await readFindings(summary.findingsPath!));
});

test("resumed component matching rejects mock settings and keeps class observers", async () => {
  const paths = await fixture();
  const summary = await scan(paths, { components: pair, maxTotalCostUsd: 1 });
  const saved = await readFindings(summary.findingsPath!);
  const calls: string[] = [];
  class Matching {
    #calls = calls;
    repository = paths.repository;
    scanOptions: ScanOptions = { mock: true };
    onDeduplicationStarted() {
      this.#calls.push("matching");
      this.scanOptions.auth = "api-key";
    }
    onWarning(message: string) {
      this.#calls.push(message);
      throw new Error("optional warning");
    }
  }
  const matchFindings = mock(
    async (_input: ScanComparisonInput, options?: ScanComparisonOptions) => {
      options?.onWarning?.("matcher warning");
      expect(options?.auth).toBeUndefined();
      return noMatches;
    },
  );
  const options = Object.assign(new Matching(), { matchFindings });
  await expect(resumeComponentMatching(saved, options)).rejects.toThrow(
    /mock/i,
  );
  expect(matchFindings).not.toHaveBeenCalled();
  options.scanOptions.mock = false;
  await resumeComponentMatching(saved, options);
  expect(calls).toEqual(["matching", "matcher warning"]);
  expect(matchFindings).toHaveBeenCalledTimes(1);
});

test("resumed matches keep input order and severity ties without changing the saved groups", async () => {
  const paths = await fixture();
  const batches = {
    "apps/api": [finding("a"), finding("unmatched"), finding("b")],
    "apps/web": [finding("c", "critical"), finding("d")],
    shared: [finding("e", "critical"), finding("f")],
  };
  const summary = await scanBatches(paths, batches, { maxTotalCostUsd: 9 });
  const saved = await readFindings(summary.findingsPath!);
  const result = await resumeComponentMatching(saved, {
    repository: paths.repository,
    matchFindings: matcher(({ after }) => ({
      matches:
        after[0]!.occurrenceId === "c"
          ? [match(["b"], ["c"]), match(["a"], ["d"])]
          : [match(["c"], ["e"]), match(["d"], ["f"])],
      uncertain: [],
    })),
  });
  expect(groups(result)).toEqual([
    ["a", "d", "f"],
    ["unmatched"],
    ["b", "c", "e"],
  ]);
  expect(result.findings.map(({ finding }) => finding.occurrenceId)).toEqual([
    "a",
    "unmatched",
    "c",
  ]);
  expect(saved).toEqual(await readFindings(summary.findingsPath!));
});

test("resumed component and finding IDs cannot alias across separators", async () => {
  const paths = await fixture();
  const summary = await scan(paths, { components: pair, maxTotalCostUsd: 9 });
  const saved = await readFindings(summary.findingsPath!);
  const [first, second] = saved.findings;
  ok(first && second);
  ok(first.sources[0] && second.sources[0]);
  first.sources[0].componentId = "app";
  first.finding.findingId = "api:issue";
  second.sources[0].componentId = "app:api";
  second.finding.findingId = "issue";
  const result = await resumeComponentMatching(saved, {
    repository: paths.repository,
    matchFindings: matcher(() => noMatches),
  });
  expect(groups(result)).toEqual([["apps/api"], ["apps/web"]]);
});

test("a transitive join keeps the earliest finding tied for highest severity", async () => {
  const paths = await fixture();
  const batches = {
    "apps/api": [finding("a"), finding("b", "critical")],
    "apps/web": [finding("c", "critical")],
    shared: [finding("d")],
  };
  const summary = await scanBatches(paths, batches, { maxTotalCostUsd: 9 });
  const saved = await readFindings(summary.findingsPath!);
  const result = await resumeComponentMatching(saved, {
    repository: paths.repository,
    matchFindings: matcher(({ after }) => ({
      matches: [
        after[0]!.occurrenceId === "c"
          ? match(["a"], ["c"])
          : match(["b", "c"], ["d"]),
      ],
      uncertain: [],
    })),
  });
  expect(groups(result)).toEqual([["a", "b", "c", "d"]]);
  expect(result.findings[0]!.finding.occurrenceId).toBe("b");
});

test("rejects already matched or inconsistent component results before matching", async () => {
  const paths = await fixture();
  const summary = await scan(paths, { maxTotalCostUsd: 9 });
  const saved = await readFindings(summary.findingsPath!);
  const matchFindings = mock(rejecting("unexpected model call"));
  const resume = (document: unknown = saved) =>
    // @ts-expect-error Exercise malformed documents from untyped callers.
    resumeComponentMatching(document, {
      repository: paths.repository,
      matchFindings,
    });
  await expect(resume(null)).rejects.toThrow("skipped matching");
  const [first, second] = saved.findings;
  ok(first && second);
  const source = second.sources[0];
  for (const invalid of [
    first,
    { ...second, sources: [{ ...source, scanId: undefined }] },
    { ...second, sources: [{ ...source, scanDir: undefined }] },
    { ...second, sources: [{ ...source, componentId: 42 }] },
    { ...second, sources: undefined },
    { ...second, sources: [{ ...source, occurrenceId: "different" }] },
    { ...second, finding: null },
    null,
  ]) {
    await expect(
      resume({ ...saved, findings: [first, invalid] }),
    ).rejects.toThrow("distinct source");
  }
  saved.deduplication.status = "completed";
  await expect(resume()).rejects.toThrow("skipped matching");
  saved.deduplication.status = "skipped";
  for (const invalid of [
    { findingId: undefined },
    { findingId: " " },
    { severity: { level: "unknown" } },
    { severity: undefined },
  ]) {
    const finding = { ...first.finding, ...invalid };
    await expect(
      resume({ ...saved, findings: [{ ...first, finding }, second] }),
    ).rejects.toThrow("finding ID and a known severity");
  }
  expect(matchFindings).not.toHaveBeenCalled();
});

test.each([false, true])(
  "rejects mock component scans before planning or runtime preparation (auto: %p)",
  async (auto) => {
    const paths = await fixture();
    const single = pair.slice(0, 1);
    const planComponents = mock(async () => ({ components: single }));
    const matchFindings = mock(rejecting("unexpected matching call"));
    const prepareRuntime = mock(rejecting("stop before running Codex"));
    const createCodex = mock(throwing("unexpected Codex client"));
    const createOperationTelemetry = mock(() => null);
    const createSecurity = mock(() =>
      TestClient.withDependencies({
        environment: {
          CODEX_HOME: join(paths.root, "codex"),
          CODEX_SECURITY_STATE_DIR: join(paths.root, "state"),
          OPENAI_API_KEY: "synthetic",
        },
        prepareRuntime,
        createCodex,
        createOperationTelemetry,
      }),
    );
    const batch = {
      ...paths,
      ...(auto ? { auto } : { components: single }),
      planComponents,
      matchFindings,
      createSecurity,
    };
    // A reused ScanOptions is structurally assignable to component settings.
    const scanOptions: ScanOptions = { mode: "standard", mock: true };
    await expect(
      runComponentScans({ ...batch, scanOptions }),
    ).rejects.toMatchObject({
      name: "ConfigurationError",
      message: expect.stringMatching(/mock/i),
    });
    await expect(
      runComponentScans({
        ...batch,
        planOnly: true,
        scanOptions: JSON.parse('{"mock":true}'),
      }),
    ).rejects.toThrow(/mock/i);
    await expect(stat(paths.outputDir)).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect(planComponents).not.toHaveBeenCalled();
    expect(createSecurity).not.toHaveBeenCalled();
    expect(createOperationTelemetry).not.toHaveBeenCalled();
    expect(prepareRuntime).not.toHaveBeenCalled();
    expect(createCodex).not.toHaveBeenCalled();
    expect(matchFindings).not.toHaveBeenCalled();

    scanOptions.mock = false;
    const result = await runComponentScans({ ...batch, scanOptions });
    expect(result.failed).toBe(1);
    expect(planComponents).toHaveBeenCalledTimes(auto ? 1 : 0);
    expect(prepareRuntime).toHaveBeenCalledTimes(1);
    expect(createCodex).not.toHaveBeenCalled();
  },
);

test("rejects unmetered planning and post-scan prompts under a total limit", async () => {
  const paths = await fixture();
  const planComponents = mock(rejecting("unexpected planner call"));
  const result = await cli(
    paths,
    ["--auto", "--plan-only", "--max-total-cost", "2"],
    { planComponents },
  );
  expect(result.code).toBe(2);
  expect(result.stderr).toContain("--component or --components-file");
  expect(planComponents).not.toHaveBeenCalled();
  for (const planOnly of [true, false])
    await expect(
      scan(paths, {
        planOnly,
        maxTotalCostUsd: 2,
        scanOptions: { postScanPrompt: "Extra turn" },
      }),
    ).rejects.toThrow("post-scan prompt");
});

test("component Markdown keeps untrusted names, titles and errors as inline text", async () => {
  const paths = await fixture();
  const name = "![component](https://example.invalid/test)";
  const title = "<h1>Forged</h1>\n\n# Heading [link](https://example.invalid)";
  const summary = await scan(paths, {
    components: [
      { name, paths: ["apps/api"] },
      { name: "Web", paths: ["apps/web"] },
    ],
    createSecurity: client(async (repository, options) => {
      if (scope(repository, options) === "apps/web") throw new Error(name);
      return completed(repository, options, [{ ...finding("f1"), title }]);
    }),
  });
  const report = await readFile(summary.reportPath!, "utf8");
  expect(report).not.toContain("![component]");
  expect(report).not.toContain("<h1>");
  expect(report).not.toContain("\n# Heading");
  expect(report).not.toContain("[link](");
  expect(report).toContain("./component-1/report.md");
  const saved = await readFindings(summary.findingsPath!);
  expect(saved.findings[0]?.finding.title).toBe(title);
});

test.each([
  { budget: ["--max-total-cost", "3"], charges: [3], expectedLimits: [1] },
  {
    budget: ["--max-total-cost", "1", "--max-cost", "0.01"],
    charges: [0.99, 0.01],
    expectedLimits: [0.01, 0.01],
  },
])(
  "distinguishes components never dispatched after a budget overrun ($budget)",
  async ({ budget, charges, expectedLimits }) => {
    const paths = await fixture();
    const limits: number[] = [];
    const { code, stderr, stdout } = await cli(
      paths,
      [
        ...components.flatMap(({ paths }) => ["--component", paths[0]!]),
        "--workers",
        "1",
        ...budget,
      ],
      {
        createSecurity: client(async (_, options) => {
          limits.push(options.maxCostUsd!);
          throw new ScanCostLimitExceededError(
            options.maxCostUsd!,
            {
              ...fakeResult([], "complete", { input_tokens: 100 }).cost!,
              estimatedUsd: charges[limits.length - 1]!,
            },
            options.outputDir!,
          );
        }),
      },
    );
    expect(limits).toEqual([...expectedLimits]);
    expect(code).toBe(2);
    const summary = JSON.parse(stdout);
    const notStarted = components.length - expectedLimits.length;
    const failures = `${expectedLimits.length} failed, ${notStarted} not started`;
    expect(summary).toMatchObject({ failed: 3, notStarted });
    expect(stderr).toContain(failures);
    const saved = await readSummary(summary.summaryPath);
    const retry = await readJson<ComponentPlan>(summary.retryPlanPath);
    expect(retry.components).toHaveLength(3);
    const report = await readFile(summary.reportPath, "utf8");
    expect(report).toContain(failures);
    for (const [index, component] of saved.components.entries()) {
      if (index < expectedLimits.length) {
        expect(component.notStarted).toBeUndefined();
        continue;
      }
      expect(component).toMatchObject({ status: "failed", notStarted: true });
      expect(report).not.toContain(`./${component.id}/`);
      expect(retry.components).toContainEqual({
        name: component.name,
        paths: component.paths,
      });
    }
  },
);

test("bounds standard scans, continues after failure, and preserves partial results", async () => {
  const paths = await fixture();
  let active = 0,
    peak = 0;
  const close = mock(async () => {});
  const seen: ScanOptions[] = [];
  const summary = await scan(paths, {
    workers: 2,
    scanOptions: {
      auth: "chatgpt",
      scanPrompt: "Check access controls",
      ownerSuggestions: true,
      maxCostUsd: 3,
    },
    onProgress: throwing("optional observer"),
    createSecurity: client(async (repository, options) => {
      expect(repository).toBe(paths.repository);
      seen.push(options);
      peak = Math.max(peak, ++active);
      await Promise.resolve();
      try {
        expect(options).toMatchObject({
          mode: "standard",
          auth: "chatgpt",
          scanPrompt: "Check access controls",
          ownerSuggestions: true,
          maxCostUsd: 3,
        });
        if (scope(repository, options) === "apps/api")
          throw new Error("Authorization: Bearer SYNTHETIC_SECRET_123");
        return await completed(
          repository,
          options,
          undefined,
          scope(repository, options) === "apps/web" ? "partial" : "complete",
        );
      } finally {
        active--;
      }
    }, close),
  });
  expect([peak, close.mock.calls.length]).toEqual([2, 2]);
  expect(seen.map(({ target }) => target)).toEqual(
    components.map(({ paths: scopes }) =>
      scopes.map((scope) => join(paths.repository, scope)),
    ),
  );
  expect(summary).toMatchObject({
    total: 3,
    completed: 2,
    failed: 1,
  });
  const saved = await readFindings(summary.findingsPath!);
  expect(saved.documentType).toBe("codex-security.component-findings");
  expect(saved.findings).toHaveLength(2);
  expect(
    saved.findings.flatMap(({ sources }) =>
      sources.map(({ scanId }) => scanId),
    ),
  ).toEqual(["apps/web", "shared"]);
  expect(await readSummary(summary.summaryPath!)).toMatchObject({
    findingCount: 2,
    components: expect.arrayContaining([
      expect.objectContaining({
        id: "component-1",
        error: "Authorization: Bearer SYNTHETIC_SECRET_123",
      }),
    ]),
  });
  expect(await readJson(summary.retryPlanPath!)).toEqual({
    components: [components[0]],
  });
  expect(
    await readFile(join(paths.outputDir, "component-2", "report.md"), "utf8"),
  ).toBe("Original report");
  expect(await readFile(summary.reportPath!, "utf8")).toContain(
    "./component-2/report.md",
  );
});

test("preserves zero, nonzero and unknown deferred review counts per component", async () => {
  const paths = await fixture();
  const summary = await scan(paths, {
    createSecurity: client(async (repository, options) => {
      const result = await completed(repository, options, []);
      const path = scope(repository, options);
      if (path === "shared") delete result.review["deferredCount"];
      else result.review["deferredCount"] = path === "apps/api" ? 0 : 1;
      return result;
    }),
  });
  const saved = await readSummary(summary.summaryPath!);
  expect(saved.components[0]?.deferredCount).toBe(0);
  expect(saved.components[1]?.deferredCount).toBe(1);
  expect(saved.components[2]).not.toHaveProperty("deferredCount");
  const report = await readFile(summary.reportPath!, "utf8");
  expect(report).toMatch(/"API".*0 deferred review items/);
  expect(report).toMatch(/"Web".*1 deferred review item\b/);
  expect(report).not.toMatch(/"Shared".*0 deferred/);
});

test("records the same scan ID before and after the registered client aborts", async () => {
  const paths = await fixture();
  const controller = new AbortController();
  const stateDir = join(paths.root, "state");
  const client = TestClient.withDependencies({
    runWorkbench: runtime.runWorkbench,
    environment: {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      CODEX_SECURITY_STATE_DIR: stateDir,
    },
  });
  const events: ComponentScanEvent[] = [];
  const summary = await scan(paths, {
    components: [components[0]!],
    createSecurity: () => ({
      close: () => client.close(),
      run: (repository, options) =>
        client.run(repository, {
          ...options,
          mock: true,
          signal: controller.signal,
          onScanStarted: () => controller.abort(),
        }),
    }),
    onScanEvent: (event) => events.push(event),
  });
  const [receipt] = (await readSummary(summary.summaryPath!)).components;
  ok(receipt);
  expect(receipt.status).toBe("failed");
  expect(receipt.outcome).toBe("canceled");
  expect(typeof receipt.scanId).toBe("string");
  expect(events.filter((event) => event.type === "lifecycle")).toMatchObject(
    ["running", "canceled"].map((status) => ({
      componentId: receipt.id,
      value: { status, scanId: receipt.scanId },
    })),
  );
});

test("a class plan observer can cancel before creating component workers", async () => {
  const paths = await fixture();
  const createSecurity = mock(client());
  class Batch {
    #controller = new AbortController();
    signal = this.#controller.signal;
    onPlan() {
      this.#controller.abort();
    }
  }
  const batch = Object.assign(new Batch(), paths, {
    components: pair,
    createSecurity,
    matchFindings: rejecting("unexpected matching call"),
  });
  await expect(runComponentScans(batch)).rejects.toMatchObject({
    name: "AbortError",
  });
  expect(createSecurity).not.toHaveBeenCalled();
  const summary = await readSummary(join(paths.outputDir, "summary.json"));
  expect(summary.components).toMatchObject([
    { outcome: "canceled", notStarted: true },
    { outcome: "canceled", notStarted: true },
  ]);
});

test("a deadline fails both running and pending components", async () => {
  const paths = await fixture();
  const controller = new AbortController();
  const reason = new DOMException("Timed out", "TimeoutError");
  await expect(
    scan(paths, {
      components: pair,
      signal: controller.signal,
      createSecurity: client(async () => {
        controller.abort(reason);
        throw reason;
      }),
    }),
  ).rejects.toBe(reason);
  const summary = await readSummary(join(paths.outputDir, "summary.json"));
  expect(summary.components).toMatchObject([
    { outcome: "failed" },
    { outcome: "failed" },
  ]);
});

test("component observers keep their original receivers through planning, scans and matching", async () => {
  const calls: string[] = [];
  class Settings {
    #calls = calls;
    async onMeasurement() {
      this.#calls.push("measured");
      throw new Error("optional measurement observer");
    }
  }
  class Batch {
    #calls = calls;
    scanOptions = new Settings();
    onWarning(message: string) {
      this.#calls.push(message);
      throw new Error("optional warning observer");
    }
    onPlan() {
      this.#calls.push("planned");
    }
    onProgress(receipt: ComponentReceipt) {
      this.#calls.push(receipt.status);
    }
    onScanEvent(event: ComponentScanEvent) {
      this.#calls.push(event.type);
    }
    onDeduplicationStarted() {
      this.#calls.push("matching");
    }
    onComplete() {
      this.#calls.push("done");
    }
  }
  const batch = Object.assign(new Batch(), await fixture(), {
    auto: true,
    workers: 1,
    planComponents: async (_repo, options) => {
      options.onWarning?.("planner warning");
      return { components: pair };
    },
    createSecurity: client(async (repo, options) => {
      options.onMeasurement?.(measurement);
      return completed(repo, options);
    }),
    matchFindings: async (_input, options) => {
      options?.onWarning?.("matcher warning");
      return noMatches;
    },
  } satisfies Partial<ComponentScanOptions>);
  const summary = await runComponentScans(batch);
  expect(summary.completed).toBe(2);
  expect(summary.deduplication?.status).toBe("completed");
  const perScan = ["started", "measured", "measurement", "completed"];
  expect(calls).toEqual([
    "planner warning",
    "planned",
    ...perScan,
    ...perScan,
    "matching",
    "matcher warning",
    "done",
  ]);
});

test("forwards scan events with their component identity without letting observers stop scans", async () => {
  const paths = await fixture();
  const events: ComponentScanEvent[] = [];
  let planned = false;
  const caller = mock(rejecting("optional caller observation"));
  const summary = await scan(paths, {
    components: pair,
    workers: 2,
    scanOptions: { onMeasurement: caller },
    onPlan(receipts) {
      expect(receipts.map(({ status }) => status)).toEqual([
        "pending",
        "pending",
      ]);
      for (const receipt of receipts) receipt.paths.splice(0);
      planned = true;
      throw new Error("optional plan observer");
    },
    onScanEvent(event) {
      events.push(event);
      if (event.type === "measurement")
        return Promise.reject(new Error("optional measurement observer"));
      throw new Error("optional event observer");
    },
    onProgress(receipt) {
      receipt.paths[0] = "changed-by-observer";
    },
    createSecurity: client(async (repository, options) => {
      expect(planned).toBe(true);
      const target = scope(repository, options);
      options.onAuthentication?.({
        method: "stored_credentials",
        verified: false,
      });
      options.onProgress?.({
        phase: "discovery",
        filesCompleted: 1,
        filesTotal: 2,
      });
      options.onActivity?.({
        id: "same-id",
        kind: "message",
        status: "completed",
        description: target,
        paths: [],
      });
      options.onSessionEvent?.({
        threadId: target,
        parentThreadId: null,
        event: {},
      });
      options.onCost?.(fakeResult([], "complete", { input_tokens: 100 }).cost!);
      options.onUsage?.(measurement.usage);
      options.onMeasurement?.(measurement);
      options.onUsageObservation?.({
        tokensUpdatedAt: null,
        accountRateLimits: [
          {
            limitId: target,
            observedAt: "2026-01-01T00:00:00Z",
            primary: { usedPercent: 75, windowMinutes: 300, resetsAt: null },
            secondary: null,
          },
        ],
      });
      options.onWorkerStatus?.({
        kind: "dispatch",
        phase: "validation",
        planned: 1,
        started: 1,
      });
      options.onWarning?.("synthetic warning");
      return completed(repository, options);
    }),
  });
  expect(caller).toHaveBeenCalledTimes(2);
  expect(caller).toHaveBeenCalledWith(measurement);
  expect((await readSummary(summary.summaryPath!)).components).toMatchObject([
    { paths: ["apps/api"], measurement, outcome: "completed" },
    { paths: ["apps/web"], measurement, outcome: "completed" },
  ]);
  for (const [index, component] of pair.entries()) {
    const received = events.filter(
      ({ componentId }) => componentId === `component-${index + 1}`,
    );
    expect(received.map(({ type }) => type)).toEqual([
      "authentication",
      "progress",
      "activity",
      "session",
      "cost",
      "usage",
      "measurement",
      "usage-observation",
      "workers",
      "warning",
    ]);
    expect(received.find(({ type }) => type === "activity")).toMatchObject({
      value: { description: component.paths.join(",") },
    });
    expect(received.find(({ type }) => type === "measurement")?.value).toEqual(
      measurement,
    );
    expect(
      received.find(({ type }) => type === "usage-observation"),
    ).toMatchObject({
      value: { accountRateLimits: [{ limitId: component.paths.join(",") }] },
    });
  }
});

const progressCost = {
  model: "gpt-5.6",
  inputTokens: 100,
  cachedInputTokens: 10,
  cacheWriteInputTokens: 0,
  outputTokens: 20,
  estimatedUsd: 0.00123,
};

test.each([
  ["dashboard", []],
  ["dashboard", ["--show-cost"]],
  ["headless", []],
  ["headless", ["--show-cost"]],
  ["unpriced", ["--show-cost"]],
  ["ci", ["--max-cost", "20"]],
] as const)(
  "renders Deep progress and usage for %s with cost flags %j",
  async (presentation, costFlags) => {
    const paths = await fixture();
    const headless = presentation === "headless" || presentation === "unpriced";
    const config = join(paths.root, "settings.yaml");
    await writeFile(config, "scan:\n  mode: deep\n");
    const { stdout, stderr, code } = await cli(
      paths,
      [
        "--config",
        config,
        "--component",
        "apps/api",
        ...(headless ? ["--headless"] : []),
        ...costFlags,
      ],
      {
        ...dependencies({
          currentDirectory: paths.root,
          environment:
            presentation === "ci" ? { CI: "true" } : { NO_COLOR: "1" },
        }),
        createSecurity: client(async (repository, options) => {
          expect(options.mode).toBe("deep");
          options.onAuthentication?.({
            method: "stored_credentials",
            credentialType: presentation === "ci" ? "api_key" : "chatgpt",
            verified: false,
          });
          for (const filesTotal of [0, 2]) {
            options.onProgress?.({
              phase: "preflight",
              filesCompleted: 0,
              filesTotal,
            });
          }
          options.onDeepProgress?.({ completed: 3, active: 2, maximum: 40 });
          await Promise.resolve();
          options.onDeepProgress?.({
            completed: 5,
            active: 0,
            maximum: 40,
            consolidating: true,
          });
          await Promise.resolve();
          options.onProgress?.({
            phase: "validation",
            filesCompleted: 2,
            filesTotal: 2,
          });
          const cost = presentation === "unpriced" ? null : progressCost;
          const usage = {
            ...measurement.usage,
            cache_write_input_tokens_reported: true,
          };
          options.onMeasurement?.({
            ...measurement,
            coverage: "complete",
            missingThreadCount: 0,
            cost,
            usage,
          });
          options.onUsage?.(usage);
          if (cost) options.onCost?.(cost);
          options.onUsageObservation?.({
            tokensUpdatedAt: "2026-01-01T07:08:09Z",
            accountRateLimits: [],
          });
          return completed(repository, options);
        }),
      },
      true,
    );
    expect(code).toBe(0);
    expect(JSON.parse(stdout)).toMatchObject({ completed: 1, findingCount: 1 });
    expect(stderr).toContain("1 finding → 1 group.");
    expect(stderr).toContain("consolidating results");
    expect(stderr.includes("\u001b[?1049h")).toBe(presentation === "dashboard");
    const priced = costFlags.length > 0 && presentation !== "unpriced";
    expect(stderr.includes("$0.00123")).toBe(priced);
    if (presentation === "unpriced")
      expect(stderr).toContain("apps/api | Cost: unavailable");
    if (!costFlags.length) expect(stderr).not.toMatch(/\bCOST\b|\bCost:/u);
    if (presentation === "dashboard") {
      expect(stderr).toContain("3 done, 2 active");
      expect(stderr).toContain("validating findings");
      expect(stderr).toMatch(/\u001b\[\?1049l[\s\S]*Component scans:/u);
    } else {
      expect(stderr.includes("apps/api | ChatGPT allowance not reported")).toBe(
        headless,
      );
      expect(stderr.match(/Tokens:/g)).toHaveLength(1);
      expect(stderr).toContain("Reviews: 3 completed, 2 active, cap 40");
      expect(stderr).toContain("apps/api preflight | File inventory: 0");
      expect(stderr).toContain("apps/api preflight | File inventory: 2");
      expect(stderr).toContain("apps/api validating findings | Files: 2/2");
      expect(stderr).toContain(
        "apps/api | Tokens: 90 uncached input, 10 cache reads, 0 cache writes, 20 output, 120 total",
      );
      expect(stderr).toMatch(/apps\/api \| .*07:08:09 UTC/u);
      expect(stderr).toContain("apps/api completed");
    }
  },
);

test.each([false, true])(
  "headless component usage follows measurement coverage (show cost: %s)",
  async (showCost) => {
    const paths = await fixture();
    const { code, stdout, stderr } = await cli(
      paths,
      [
        "--component",
        "apps/api",
        "--headless",
        ...(showCost ? ["--show-cost"] : []),
      ],
      {
        createSecurity: client(async (repository, options) => {
          options.onMeasurement?.({ ...measurement, cost: progressCost });
          options.onMeasurement?.({
            ...measurement,
            coverage: "unavailable",
            usage: null,
          });
          options.onMeasurement?.({
            ...measurement,
            coverage: "complete",
            missingThreadCount: 0,
            cost: progressCost,
          });
          options.onUsage?.(measurement.usage);
          options.onCost?.(progressCost);
          return completed(repository, options);
        }),
      },
    );
    expect(code).toBe(0);
    expect(JSON.parse(stdout)).toMatchObject({ completed: 1 });
    const readings = stderr
      .split("\n")
      .filter((line) => line.includes("apps/api | Tokens:"));
    expect(readings).toHaveLength(3);
    expect(readings[0]).toContain("120 total (partial)");
    expect(readings[1]).toContain("Tokens: unavailable");
    expect(readings[2]).toContain("120 total");
    expect(readings[2]).not.toContain("partial");
    expect(stderr.match(/Cost: /g) ?? []).toHaveLength(showCost ? 3 : 0);
    if (showCost) {
      expect(stderr).toMatch(/Cost: \$0\.00123.*\(partial\)/u);
      expect(stderr).toContain("Cost: unavailable");
    }
  },
);

test("CLI escapes component names and errors in headless output and preserves their saved values", async () => {
  const paths = await fixture();
  const name = "API\u001b[2J\nnext\u009bline";
  const planFile = join(paths.root, "plan.json");
  await writeFile(
    planFile,
    JSON.stringify({ components: [{ name, paths: ["apps/api"] }] }),
  );
  const failure = "Component failed: token=SYNTHETIC_VALUE\u001b[2J\ncontinued";
  const { stdout, stderr, code } = await cli(
    paths,
    ["--components-file", planFile, "--headless"],
    {
      createSecurity: client(async (_repository, options) => {
        options.onProgress?.({
          phase: "validation",
          filesCompleted: 1,
          filesTotal: 1,
        });
        throw new Error(failure);
      }),
    },
  );
  expect(code).toBe(2);
  expect(stderr).toContain("API [2J next line validating findings");
  expect(stderr).toContain("API [2J next line failed:");
  expect(stderr).toContain(
    "Component failed: token=SYNTHETIC_VALUE [2J continued\n",
  );
  expect(stderr).not.toMatch(/[\u001b\u009b]/u);
  const result = JSON.parse(stdout);
  expect(await readJson(result.summaryPath)).toMatchObject({
    components: [expect.objectContaining({ name, error: failure })],
  });
});

test("CLI restores the dashboard and reports saved partial results on cancellation", async () => {
  const paths = await fixture();
  const signals = new FakeSignals();
  const { code, stderr } = await cli(
    paths,
    ["--component", "apps/api", "--component", "apps/web", "--workers", "1"],
    {
      ...dependencies({ currentDirectory: paths.root, signals }),
      createSecurity: client(async (repository, options) => {
        const result = await completed(repository, options);
        signals.emit("SIGINT");
        return result;
      }),
    },
    true,
  );
  expect(code).toBe(130);
  expect(
    await readJson(join(paths.outputDir, "retry-components.json")),
  ).toEqual({
    components: [{ name: "apps/web", paths: ["apps/web"] }],
  });
  expect(stderr).toContain("1 complete, 0 failed, 1 not started");
  expect(stderr).toContain("Retry with --components-file");
  expect(stderr).toMatch(/\u001b\[\?1049l[\s\S]*Component scans:/u);
  expect(
    groups(await readFindings(join(paths.outputDir, "findings.json"))),
  ).toEqual([["apps/api"]]);
  expect(
    [...signals.listeners.values()].every((listeners) => listeners.size === 0),
  ).toBe(true);
});

test("merges confirmed root causes with complete evidence and the highest severity", async () => {
  const paths = await fixture();
  const config = {
    codexOverrides: {
      model: "synthetic-model",
      model_provider: "synthetic-provider",
      model_reasoning_effort: "high",
    },
  };
  const inputs: ScanComparisonInput[] = [];
  const batches = {
    "apps/api": [finding("a1"), finding("a2"), finding("u1")],
    "apps/web": [finding("b1"), finding("b2", "critical"), finding("u2")],
    shared: [finding("c1"), finding("c2")],
  };
  const onDeduplicationStarted = mock(throwing("optional observer"));
  const summary = await scanBatches(paths, batches, {
    config,
    onDeduplicationStarted,
    matchFindings: matcher((input, options) => {
      inputs.push(input);
      expect(options).toMatchObject({
        config,
        allowHistoricalUncertainty: true,
      });
      return inputs.length === 1
        ? {
            matches: [match(["a1", "a2"], ["b1", "b2"])],
            uncertain: [uncertain("u1", "u2")],
          }
        : {
            matches: [match(["b2"], ["c1"]), match(["u1", "u2"], ["c2"])],
            uncertain: [],
          };
    }),
  });
  expect(onDeduplicationStarted).toHaveBeenCalledTimes(1);
  expect(inputs[1]!.before.map((f) => f.occurrenceId)).toEqual([
    "a1",
    "a2",
    "u1",
    "b1",
    "b2",
    "u2",
  ]);
  expect(summary.deduplication).toEqual({
    status: "completed",
    confirmedGroups: 2,
    uncertainPairs: 0,
  });
  const saved = await readFindings(summary.findingsPath!);
  expect(groups(saved)).toEqual([
    ["a1", "a2", "b1", "b2", "c1"],
    ["u1", "u2", "c2"],
  ]);
  expect(saved.deduplication.matches[1]?.beforeOccurrenceIds).toEqual([
    "a1",
    "a2",
    "b1",
    "b2",
  ]);
  expect(saved.findings[0]?.finding).toMatchObject({
    occurrenceId: "b2",
    severity: { level: "critical" },
  });
  expect(saved.deduplication.matches).toHaveLength(3);
  expect(saved.deduplication.confirmedGroups).toBe(2);
  expect(saved.deduplication.uncertain).toEqual([]);
  expect(
    (
      await readJson<FindingsDocument>(
        join(paths.outputDir, "component-1", "findings.json"),
      )
    ).findings,
  ).toEqual(batches["apps/api"]);
});

test("rejects separate matches against two members of one confirmed group", async () => {
  const paths = await fixture();
  const batches = {
    "apps/api": [finding("a")],
    "apps/web": [finding("b")],
    shared: [finding("c"), finding("d")],
  };
  const summary = await scanBatches(paths, batches, {
    matchFindings: matcher(({ after }) => ({
      matches:
        after.length === 1
          ? [match(["a"], ["b"])]
          : [match(["a"], ["c"]), match(["b"], ["d"])],
      uncertain: [],
    })),
  });
  const saved = await readFindings(summary.findingsPath!);
  expect(groups(saved)).toEqual([["a", "b"], ["c"], ["d"]]);
  expect(summary.deduplication?.status).toBe("failed");
});

test("keeps related and uncertain findings separate even when fingerprints agree", async () => {
  const paths = await fixture();
  const maybe = uncertain("a", "b");
  const related = {
    beforeOccurrenceId: "a",
    afterOccurrenceId: "c",
    reason: "Independent controls.",
  };
  const summary = await scan(paths, {
    components: pair,
    createSecurity: client(async (repository, options) =>
      completed(
        repository,
        options,
        scope(repository, options) === "apps/api"
          ? [finding("a", "high", "same")]
          : [finding("b", "high", "same"), finding("c")],
      ),
    ),
    matchFindings: matcher(() => ({
      matches: [],
      uncertain: [maybe],
      related: [related],
    })),
  });
  const saved = await readFindings(summary.findingsPath!);
  expect(groups(saved)).toEqual([["a"], ["b"], ["c"]]);
  const report = await readFile(summary.reportPath!, "utf8");
  expect(report).toContain("3 finding groups.");
  expect(report).toContain("1 possible duplicate pair separate");
  expect(saved.findings).toMatchObject([
    { finding: { findingId: "same" } },
    { finding: { findingId: "same" } },
    { finding: { findingId: "c" } },
  ]);
  expect(saved.deduplication).toMatchObject({
    confirmedGroups: 0,
    uncertainPairs: 1,
    uncertain: [maybe],
    related: [related],
  });
});

test("filters only related pairs joined by a later component", async () => {
  const paths = await fixture();
  const batches = {
    "apps/api": [finding("a")],
    "apps/web": [finding("b"), finding("c")],
    shared: [finding("d")],
  };
  const separate = uncertain("a", "c");
  const summary = await scanBatches(paths, batches, {
    matchFindings: matcher(({ after }) =>
      after.length === 2
        ? {
            matches: [],
            uncertain: [],
            related: [uncertain("a", "b"), separate],
          }
        : { matches: [match(["a", "b"], ["d"])], uncertain: [] },
    ),
  });
  const saved = await readFindings(summary.findingsPath!);
  expect(groups(saved)).toEqual([["a", "b", "d"], ["c"]]);
  expect(saved.deduplication.related).toEqual([separate]);
});

test.each([0, 1])(
  "skips matching with %i populated components",
  async (populated) => {
    const paths = await fixture();
    const matchFindings = mock(rejecting("unexpected model call"));
    const summary = await scan(paths, {
      createSecurity: client(async (repository, options) =>
        completed(
          repository,
          options,
          populated && scope(repository, options) === "apps/web"
            ? [finding("one")]
            : [],
        ),
      ),
      matchFindings,
    });
    expect(await readFile(summary.reportPath!, "utf8")).toContain(
      populated ? "1 finding group." : "0 finding groups.",
    );
    expect(matchFindings).toHaveBeenCalledTimes(0);
    expect(summary.deduplication).toEqual({
      status: "completed",
      confirmedGroups: 0,
      uncertainPairs: 0,
    });
  },
);

test("keeps completed results when the caller cancels matching", async () => {
  const paths = await fixture();
  const controller = new AbortController();
  const reason = new Error("Matching canceled by caller");
  await expect(
    scan(paths, {
      components: pair,
      signal: controller.signal,
      matchFindings: async (_input, options) => {
        expect(options?.signal).toBe(controller.signal);
        controller.abort(reason);
        options!.signal!.throwIfAborted();
        return noMatches;
      },
    }),
  ).rejects.toBe(reason);
  expect(
    await readSummary(join(paths.outputDir, "summary.json")),
  ).toMatchObject({
    completed: 2,
    failed: 0,
    deduplication: {
      status: "failed",
      error: "Cross-component matching was canceled.",
    },
  });
  expect(
    groups(await readFindings(join(paths.outputDir, "findings.json"))),
  ).toEqual([["apps/api"], ["apps/web"]]);
});

test("rejects escaped component paths and output inside the enclosing worktree", async () => {
  const paths = await fixture();
  const observeRuns = mock(rejecting("unexpected"));
  await expect(
    scan(paths, {
      components: [...components, { name: "outside", paths: ["../"] }],
      createSecurity: client(observeRuns),
    }),
  ).rejects.toThrow("outside the repository");
  await symlink(
    paths.root,
    join(paths.repository, "outside"),
    process.platform === "win32" ? "junction" : "dir",
  );
  await expect(
    normalizeComponentPlan(paths.repository, {
      components: [{ name: "link", paths: ["outside"] }],
    }),
  ).rejects.toThrow("outside the repository");
  expect(observeRuns).toHaveBeenCalledTimes(0);
  git(paths.repository, "init", "-q");
  const apps = join(paths.repository, "apps");
  const rejectOutput = () =>
    expect(
      scan(paths, {
        repository: apps,
        outputDir: join(paths.repository, "results"),
        components: [{ name: "API", paths: ["api"] }],
      }),
    ).rejects.toThrow("must be outside the protected scan root");
  await rejectOutput();
  git(apps, "init", "-q");
  await rejectOutput();
});

test.skipIf(process.platform === "win32")(
  "follows symlink parent traversal through component planning and execution",
  async () => {
    const paths = await fixture();
    await mkdir(join(paths.repository, "api"));
    await writeFile(join(paths.repository, "api", "decoy.ts"), "export {};\n");
    await symlink("apps/web", join(paths.repository, "link"));
    const proposed = { components: [{ name: "API", paths: ["link/../api"] }] };
    const planned = await planComponents(paths.repository, {
      codex: fakeCodex(() => proposed),
    });
    const run = mock(completed);
    const summary = await scan(paths, {
      ...proposed,
      createSecurity: client(run),
    });
    const expected = { name: "API", paths: ["apps/api"] };
    expect(planned.components[0]).toEqual(expected);
    expect(await readJson(summary.planPath)).toEqual({
      components: [expected],
    });
    expect(run.mock.calls.map(([, options]) => options.target)).toEqual([
      [join(paths.repository, "apps/api")],
    ]);
  },
);

test("keeps literal component paths through planning and execution", async () => {
  const paths = await fixture();
  const literals = ["~/src", "$HOME/src", "%HOME%/src", "space name"];
  for (const path of literals) {
    await mkdir(join(paths.repository, path), { recursive: true });
    await writeFile(join(paths.repository, path, "app.ts"), "export {};\n");
  }
  const proposed = {
    components: literals.map((path) => ({ name: path, paths: [path] })),
  };
  proposed.components[0]!.paths.unshift("./~/src");
  const plan = await normalizeComponentPlan(paths.repository, proposed);
  expect(plan.components[0]!.paths).toEqual(["~/src"]);
  git(paths.repository, "init", "-q");
  const automatic = await planComponents(paths.repository, {
    codex: fakeCodex(() => proposed),
  });
  expect(automatic.components.slice(0, literals.length)).toEqual(
    plan.components,
  );
  const observed: (readonly string[])[] = [];
  const summary = await scan(paths, {
    components: plan.components,
    createSecurity: client(async (repository, options) => {
      const target = await normalizeTarget(repository, options.target!);
      observed.push(target.paths);
      expect(options.target).toEqual(
        target.paths.map((path) => join(repository, path)),
      );
      return await completed(repository, options, []);
    }),
  });
  expect(summary).toMatchObject({ completed: literals.length, failed: 0 });
  expect(observed).toEqual(literals.map((path) => [path]));
  expect(await readJson(summary.planPath)).toEqual(plan);
});

test("component inventory uses the shared Git runner without fsmonitor callbacks", async () => {
  const paths = await fixture();
  git(paths.repository, "init", "-q");
  git(paths.repository, "add", ".");
  const marker = join(paths.root, "fsmonitor-called");
  const hook = join(paths.root, "fsmonitor-hook");
  await writeFile(
    hook,
    `#!/bin/sh\nprintf called > '${marker.replaceAll("'", `'"'"'`)}'\nprintf '\\0'\n`,
    { mode: 0o700 },
  );
  git(paths.repository, "config", "core.fsmonitor", hook);
  const plan = await planComponents(paths.repository, {
    codex: fakeCodex(() => ({
      components: [{ name: "Source", paths: ["."] }],
    })),
  });
  expect(plan.components).toHaveLength(1);
  expect(await stat(marker).catch(() => null)).toBeNull();
});

test.each(["inline", "global"])(
  "component inventory preserves inherited %s Git exclusions",
  async (configuration) => {
    const paths = await fixture();
    git(paths.repository, "init", "-q");
    const excludes = join(paths.root, "excludes");
    const config = join(paths.root, "gitconfig");
    await writeFile(excludes, "ignored.ts\n");
    await writeFile(join(paths.repository, "ignored.ts"), "export {};\n");
    git(
      paths.repository,
      "config",
      "--file",
      config,
      "core.excludesFile",
      excludes,
    );
    const previousEnvironment = process.env;
    process.env = {
      ...previousEnvironment,
      ...(configuration === "inline"
        ? {
            GIT_CONFIG_COUNT: "1",
            GIT_CONFIG_KEY_0: "core.excludesFile",
            GIT_CONFIG_VALUE_0: excludes,
          }
        : { GIT_CONFIG_GLOBAL: config }),
    };
    try {
      const plan = await planComponents(paths.repository, {
        codex: codexWithRun(async (prompt) => {
          expect(prompt).not.toContain("ignored.ts");
          return {
            finalResponse: JSON.stringify({ components: [components[0]] }),
          };
        }),
      });
      expect(plan.components.flatMap(({ paths }) => paths)).not.toContain(
        "ignored.ts",
      );
    } finally {
      process.env = previousEnvironment;
    }
  },
);

test("refuses malformed Git metadata and identifies the failing non-ASCII path", async () => {
  const { repository, root } = await fixture();
  const name = "git-日本語-😀";
  const metadata = join(root, name);
  git(repository, "init", "-q", "--separate-git-dir", metadata);
  git(repository, "config", "core.worktree", repository);
  await writeFile(join(metadata, "index"), "broken index");
  const response = mock(() => ({ components: pair }));
  const plan = () => planComponents(repository, { codex: fakeCodex(response) });
  await expect(plan()).rejects.toThrow(name);
  await writeFile(join(metadata, "config"), "[broken config\n");
  await expect(plan()).rejects.toThrow("bad config line");
  expect(response).not.toHaveBeenCalled();
});

test("plans from a Git inventory without tools or ignored files", async () => {
  const paths = await fixture();
  git(paths.repository, "init", "-q");
  await writeFile(join(paths.repository, ".gitignore"), "ignored/\n");
  await mkdir(join(paths.repository, "ignored"));
  await writeFile(join(paths.repository, "ignored", "secret.txt"), "synthetic");
  const plan = await planComponents(paths.repository, {
    cyberAccessProgram: "daybreak_blue",
    codex: {
      startThread(options) {
        expect(options).toMatchObject({
          threadSource: "security_scan",
          sandboxMode: "read-only",
          approvalPolicy: "never",
          networkAccessEnabled: false,
        });
        return {
          async run(prompt, options) {
            expect(prompt).toContain("apps/api");
            expect(prompt).not.toContain("secret.txt");
            expect(options.outputSchema).toBeDefined();
            expect(options.cyberAccessProgram).toBe("daybreak_blue");
            return {
              finalResponse: JSON.stringify({ components: [components[0]] }),
            };
          },
        };
      },
    },
  });
  expect(plan.components).toEqual([
    components[0]!,
    {
      name: "Other files",
      paths: [".gitignore", "apps/web", "package.json", "shared"],
    },
  ]);
  for (const path of ["ignored", "ignored/secret.txt"]) {
    const proposed = { components: [{ name: "Ignored", paths: [path] }] };
    await expect(
      planComponents(paths.repository, { codex: fakeCodex(() => proposed) }),
    ).rejects.toThrow("file inventory");
    expect(await normalizeComponentPlan(paths.repository, proposed)).toEqual(
      proposed,
    );
  }
});

test.each(["submodule", "untracked repository"])(
  "includes files from a nested %s in the component inventory",
  async (kind) => {
    const { root, repository } = await fixture();
    const source = join(root, "payments");
    await mkdir(join(source, "src"), { recursive: true });
    await writeFile(join(source, ".gitignore"), "ignored.ts\n");
    await writeFile(join(source, "src", "refund.ts"), "export {};\n");
    for (const directory of [source, repository]) {
      git(directory, "init", "-q");
      commit(directory);
    }
    const nested = join(repository, "libs", "payments");
    await mkdir(dirname(nested));
    if (kind === "submodule")
      git(
        repository,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "--quiet",
        "add",
        source,
        "libs/payments",
      );
    else await rename(source, nested);
    await writeFile(join(nested, "ignored.ts"), "export {};\n");

    const plan = await planComponents(repository, {
      codex: codexWithRun(async (prompt) => {
        const { directories } = JSON.parse(prompt.split("\n").at(-1)!);
        expect(directories).toContainEqual({
          path: "libs/payments",
          fileCount: 2,
        });
        return { finalResponse: JSON.stringify({ components: pair }) };
      }),
    });
    expect(plan.components.at(-1)).toMatchObject({ name: "Other files" });
    expect(plan.components.at(-1)!.paths).toContain("libs");
  },
);

test.each(["selected", "omitted"])(
  "auto skips an excluded submodule index and scans its %s sibling once",
  async (selection) => {
    const paths = await fixture();
    const { repository, root } = paths;
    const source = join(root, "source");
    await mkdir(join(source, "private"), { recursive: true });
    await writeFile(join(source, "private", "package.json"), "{}");
    await writeFile(join(source, "package.json"), "{}");
    await writeFile(join(source, ".gitignore"), "go.mod\n");
    for (const directory of [source, repository]) {
      git(directory, "init", "-q");
      commit(directory);
    }
    const skip = "libs/skip";
    const keep = "libs/skip-public";
    for (const path of [skip, keep])
      git(
        repository,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "--quiet",
        "add",
        source,
        path,
      );
    commit(repository);
    await writeFile(join(repository, keep, "go.mod"), "module ignored\n");
    await writeFile(join(repository, keep, "untracked.ts"), "export {};\n");
    const gitDir = git(
      join(repository, skip),
      "rev-parse",
      "--absolute-git-dir",
    );
    // Enumerating this submodule would fail even if its files were filtered later.
    await writeFile(join(gitDir, "index"), "broken index");
    const config = join(root, "config.json");
    await writeJson(config, {
      scan: { exclude_paths: [`./${skip}/`, `${keep}/private`] },
    });

    const proposed = [{ name: "Apps", paths: ["apps"] }];
    if (selection === "selected")
      proposed.push({ name: "Library", paths: [keep] });
    const { codex, calls } = recordingCodex({ components: proposed });
    const inventories: string[][] = [];
    const { code, stderr } = await cli(
      paths,
      ["--auto", "--config", config, "--workers", "1"],
      {
        planComponents: (repo, options) =>
          planComponents(repo, { ...options, codex }),
        matchFindings: async () => noMatches,
        createSecurity: client(async (repo, options) => {
          const { normalized, excludePaths } = await normalizeScanScope(
            repo,
            options.target!,
            options.excludePaths,
          );
          inventories.push(
            await scopedInventory(paths, normalized.paths, excludePaths),
          );
          return completed(repo, options, []);
        }),
      },
    );
    expect(code, stderr).toBe(0);
    expect(calls).toHaveLength(1);
    const { prompt } = calls[0]!;
    const { directories, manifests } = JSON.parse(prompt.split("\n").at(-1)!);
    expect(directories).toContainEqual({ path: "libs", fileCount: 3 });
    expect(manifests).toContain(`${keep}/package.json`);
    expect(prompt).not.toContain(JSON.stringify(skip));
    expect(prompt).not.toContain(`${skip}/`);
    expect(prompt).not.toContain(`${keep}/private`);
    expect(prompt).not.toContain(`${keep}/go.mod`);
    const plan = await readJson<ComponentPlan>(
      join(paths.outputDir, "components.json"),
    );
    const other = [".gitmodules", "package.json", "shared"];
    if (selection === "omitted") other.push("libs");
    expect(plan.components).toEqual([
      ...proposed,
      { name: "Other files", paths: other.sort() },
    ]);
    const nested = inventories
      .map((files) => files.filter((path) => path.startsWith("libs/")).sort())
      .filter((files) => files.length);
    expect(nested).toEqual([
      [`${keep}/.gitignore`, `${keep}/package.json`, `${keep}/untracked.ts`],
    ]);
  },
);

test("rejects a linked parent before reading a nested Git index", async () => {
  const { root, repository } = await fixture();
  git(repository, "init", "-q");
  const revision = commit(repository);
  git(
    repository,
    "update-index",
    "--add",
    "--cacheinfo",
    `160000,${revision},libs/payments`,
  );
  const outside = join(root, "outside", "payments");
  await mkdir(outside, { recursive: true });
  git(outside, "init", "-q");
  // Reading this index would fail with a Git error instead of rejecting the link.
  await writeFile(join(outside, ".git", "index"), "broken index");
  await symlink(
    dirname(outside),
    join(repository, "libs"),
    process.platform === "win32" ? "junction" : "dir",
  );
  await expect(
    planComponents(repository, {
      codex: fakeCodex(() => ({ components: pair })),
    }),
  ).rejects.toThrow("submodule path is linked");
});

test.each(["Git", "plain directory"])(
  "preserves exact UTF-8 paths in a %s inventory",
  async (kind) => {
    const repository = join(await temporaryDirectory(), "repository");
    await mkdir(repository);
    if (kind === "Git") execFileSync("git", ["-C", repository, "init", "-q"]);
    const paths = ["name-\uFFFD.ts", "\uFEFF来源.ts", "résumé.ts", "🙂.ts"];
    for (const path of paths)
      await writeFile(join(repository, path), "export {};\n");
    const proposed = { components: [{ name: "Sources", paths }] };
    const response = mock(() => proposed);
    const options = { codex: fakeCodex(response) };
    // Windows and macOS cannot represent the synthetic 0xff filename.
    if (!["win32", "darwin"].includes(process.platform)) {
      const invalid = Buffer.concat([
        Buffer.from(join(repository, "name-")),
        Buffer.from([0xff]),
        Buffer.from(".ts"),
      ]);
      await writeFile(invalid, "export {};\n");
      await expect(planComponents(repository, options)).rejects.toBeInstanceOf(
        TypeError,
      );
      expect(response).not.toHaveBeenCalled();
      await unlink(invalid);
      await symlink("missing.ts", invalid);
    }
    expect(await planComponents(repository, options)).toEqual(proposed);
    expect(response).toHaveBeenCalledTimes(1);
  },
);

test("leaves configured exclusions out of automatic components", async () => {
  const paths = await fixture();
  git(paths.repository, "init", "-q");
  await runComponentScans({
    repository: paths.repository,
    outputDir: paths.outputDir,
    auto: true,
    planOnly: true,
    scanOptions: { excludePaths: ["apps/web/", "shared"] },
    planComponents: (repository, options) =>
      planComponents(repository, {
        ...options,
        codex: codexWithRun(async (prompt) => {
          expect(prompt).toContain("apps/api");
          expect(prompt).not.toContain("apps/web");
          return {
            finalResponse: JSON.stringify({ components: [components[0]] }),
          };
        }),
      }),
  });
  const plan = JSON.parse(
    await readFile(join(paths.outputDir, "components.json"), "utf8"),
  );
  expect(plan.components).toEqual([
    components[0]!,
    { name: "Other files", paths: ["package.json"] },
  ]);
});

test.each(["Git", "plain directory"])(
  "prunes excluded trees before inspecting descendants in a %s inventory",
  async (kind) => {
    const repository = await temporaryDirectory();
    if (kind === "Git") git(repository, "init", "-q");
    const skip = "来源-src";
    const keep = skip + "-public";
    for (const path of [skip, keep]) {
      await mkdir(join(repository, path));
      await writeFile(join(repository, path, "package.json"), "{}");
    }
    // A valid excluded ancestor may contain names that cannot be decoded.
    if (!["darwin", "win32"].includes(process.platform))
      await writeFile(
        Buffer.concat([
          Buffer.from(join(repository, skip, "bad-")),
          Buffer.from([0xff]),
        ]),
        "",
      );

    // On case-insensitive volumes the configured spelling may differ.
    const upper = skip.toUpperCase();
    const alias = await stat(join(repository, upper)).catch(nullIfMissingFile);
    const proposed = { components: [{ name: "Public", paths: [keep] }] };
    const options = {
      codex: codexWithRun(async (prompt: string) => {
        const { manifests } = JSON.parse(prompt.split("\n").at(-1)!);
        expect(manifests).toEqual([keep + "/package.json"]);
        return { finalResponse: JSON.stringify(proposed) };
      }),
    };
    expect(
      await planComponents(repository, {
        ...options,
        excludePaths: [`./${alias ? upper : skip}/`],
      }),
    ).toEqual(proposed);
    await expect(
      planComponents(repository, { ...options, excludePaths: ["."] }),
    ).rejects.toThrow("No files found");
  },
);

test("plans Unicode files when directory entry types are unknown", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const paths = ["name-\uFFFD.ts", "\uFEFF来源.ts", "résumé/🙂.ts"];
  for (const path of [...paths, "nested/.git/ignored.ts"]) {
    await mkdir(dirname(join(repository, path)), { recursive: true });
    await writeFile(join(repository, path), "export {};\n");
  }
  const module = await buildNodeModule("src/component-plan.ts");
  const proposed = { components: [{ name: "Sources", paths }] };
  const output = execFileSync(
    nodeCommand().command,
    [
      "--input-type=module",
      "--eval",
      `
      import assert from "node:assert/strict";
      const binding = process.binding("fs");
      const original = binding.readdir;
      let unknownEntries = 0;
      binding.readdir = async function (...args) {
        const result = await original.apply(this, args);
        if (args[2] === true) {
          unknownEntries += result[1].length;
          result[1].fill(0);
        }
        return result;
      };
      const { planComponents } = await import(${JSON.stringify(pathToFileURL(module).href)});
      const proposed = ${JSON.stringify(proposed)};
      const plan = await planComponents(${JSON.stringify(repository)}, {
        codex: { startThread: () => ({ run: async () => ({ finalResponse: JSON.stringify(proposed) }) }) },
      });
      assert.ok(unknownEntries > 0);
      console.log(JSON.stringify(plan));
    `,
    ],
    { encoding: "utf8" },
  );
  expect(JSON.parse(output)).toEqual(proposed);
});

test("batches root files, package scopes and manifests without losing prompt entries", () => {
  const names = Array.from(
    { length: 3500 },
    (_, i) => String(i).padStart(4, "0") + "x".repeat(180),
  );
  const roots = names.map((name) => name + ".ts");
  const manifests = names.map((name) => `packages/${name}/package.json`);
  const files = [...roots, ...manifests];
  const batches = [...componentPlanningBatches(files)];
  expect(batches.length).toBeGreaterThan(1);
  expect(batches.flatMap((batch) => batch.files)).toEqual(files);
  const inventories = batches.map(({ prompt, files: batch }) => {
    expect(prompt.length).toBeLessThanOrEqual(1048576);
    const inventory = JSON.parse(prompt.split("\n").at(-1)!);
    const scopes = new Set(inventory.scopes);
    expect(scopes.has(".")).toBe(false);
    const missing = batch.filter((file) => {
      const parent = file.slice(0, file.lastIndexOf("/"));
      return (
        !scopes.has(file) &&
        !(
          file.startsWith("packages/") &&
          (scopes.has(parent) || scopes.has("packages"))
        )
      );
    });
    expect(missing).toEqual([]);
    return inventory;
  });
  expect(inventories.flatMap((row) => row.rootFiles)).toEqual(roots);
  expect(inventories.flatMap((row) => row.manifests)).toEqual(manifests);
});

async function bundledScanOptions(model = "gpt-test") {
  return {
    environment: {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      CODEX_HOME: await temporaryDirectory(),
      OPENAI_API_KEY: "synthetic-key",
      CODEX_API_KEY: "secondary",
    },
    config: {
      codexOverrides: {
        model,
        model_catalog_json: nativeModelCatalog,
        chatgpt_base_url: "http://127.0.0.1:1",
        openai_base_url: "http://127.0.0.1:1/v1",
      },
    },
  };
}

const bundledTurn = (response: unknown) =>
  spyOn(Thread.prototype, "run").mockResolvedValue({
    finalResponse: JSON.stringify(response),
    items: [],
    usage: null,
  });

test("planning requests Standard when a fallback warning observer throws or rejects", async () => {
  const repository = await temporaryDirectory();
  await writeFile(join(repository, "index.ts"), "export {};");
  const options = await bundledScanOptions("absent-from-catalog");
  const plan = { components: [{ name: "App", paths: ["index.ts"] }] };
  using turn = bundledTurn(plan);
  for (const observer of [
    throwing("logger failed"),
    rejecting("logger failed"),
  ]) {
    const onWarning = mock(observer);
    expect(await planComponents(repository, { ...options, onWarning })).toEqual(
      plan,
    );
    expect(onWarning).toHaveBeenCalledTimes(1);
    expect(turn.mock.lastCall?.[1]?.cyberAccessProgram).toBe("standard");
  }
});

test("component matching requests Blue with the bundled model catalog", async () => {
  const paths = await fixture();
  using turn = bundledTurn(noMatches);
  const result = await scan(paths, {
    components: pair,
    matchFindings: undefined,
    ...(await bundledScanOptions()),
  });
  expect(result.deduplication?.error).toBeUndefined();
  expect(
    turn.mock.calls.map(([, options]) => options?.cyberAccessProgram),
  ).toEqual(["daybreak_blue"]);
});

test("plans and fills gaps within each batch, enforcing its scope and cancellation boundary", async () => {
  const repository = await temporaryDirectory();
  const branches = ["apps/api", "apps/sdk", "apps/web", "apps/worker"];
  // Manifest names fill the prompt without thousands of nested directories.
  const segment = "x".repeat(190);
  for (const branch of branches) {
    const path = join(repository, branch, segment, segment, segment);
    await mkdir(path, { recursive: true });
    for (let i = 0; i < 440; i++)
      await writeFile(join(path, `${i}-${"m".repeat(45)}.csproj`), "");
  }
  const batches: string[][] = [];
  const threads = new Set<Thread>();
  using discovery = spyOn(cyberAccess, "resolveScanCyberAccessProgram");
  using _turn = spyOn(Thread.prototype, "run").mockImplementation(
    async function (this: Thread, input, options) {
      threads.add(this);
      expect(options?.cyberAccessProgram).toBe("daybreak_blue");
      const prompt = String(input);
      expect(prompt.length).toBeLessThanOrEqual(1_048_576);
      const { scopes } = JSON.parse(prompt.split("\n").at(-1)!);
      batches.push(scopes);
      return {
        finalResponse: JSON.stringify({
          components: [{ name: "Selected", paths: [scopes[0]] }],
        }),
        items: [],
        usage: null,
      };
    },
  );
  const options = await bundledScanOptions();
  const plan = await planComponents(repository, options);
  expect(discovery).toHaveBeenCalledTimes(1);
  expect(discovery.mock.calls[0]![0].environment["CODEX_API_KEY"]).toBe(
    options.environment.OPENAI_API_KEY,
  );
  expect(threads.size).toBeGreaterThan(1);
  expect(threads.size).toBe(batches.length);
  expect(plan.components.some(({ name }) => name === "Other files")).toBe(true);
  expect(plan.components.flatMap(({ paths }) => paths).sort()).toEqual(
    branches,
  );
  for (const component of plan.components)
    expect(
      batches.some((scopes) =>
        component.paths.every((path) => scopes.includes(path)),
      ),
    ).toBe(true);

  const propose = (path: string) => ({
    components: [{ name: "Selected", paths: [path] }],
  });
  await expect(
    planComponents(repository, { codex: fakeCodex(() => propose("apps")) }),
  ).rejects.toThrow("outside its planning batch");
  const controller = new AbortController();
  const reason = new Error("planning canceled");
  const run = mock(() => {
    controller.abort(reason);
    return propose(branches[0]!);
  });
  await expect(
    planComponents(repository, {
      signal: controller.signal,
      codex: fakeCodex(run),
    }),
  ).rejects.toBe(reason);
  expect(run).toHaveBeenCalledTimes(1);
});

async function writeIgnoredBuildTree(repository: string, source: string) {
  await mkdir(join(repository, source, "build"), { recursive: true });
  for (const file of ["app.ts", "build/tracked.ts"])
    await writeFile(join(repository, source, file), "export {};\n");
  await writeFile(join(repository, ".gitignore"), "build/\n");
}

test("keeps scoped inventories and plans aligned after a case-only Git rename", async () => {
  const paths = await fixture();
  const source = "src";
  const uppercase = source.toUpperCase();
  const runGit = (...args: string[]) =>
    execFileSync(
      "git",
      [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "core.hooksPath=" + join(paths.root, "hooks"),
        ...args,
      ],
      {
        cwd: paths.repository,
        encoding: "utf8",
        stdio: "pipe",
        env: {
          ...process.env,
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_CONFIG_GLOBAL: join(paths.root, "gitconfig"),
        },
      },
    ).trim();
  await writeIgnoredBuildTree(paths.repository, source);
  runGit("init", "-q", "-b", "main");
  runGit("add", "--force", ".");
  runGit("commit", "-qm", "Original");
  runGit("switch", "-c", "rename");
  runGit("mv", source, "renaming");
  runGit("mv", "renaming", uppercase);
  runGit("commit", "-qm", "Rename source directory");
  await writeFile(
    join(paths.repository, uppercase, "build", "cache.tmp"),
    "ignored build output\n",
  );
  runGit("switch", "main");
  expect(runGit("status", "--porcelain")).toBe("");
  const entries = await readdir(paths.repository);
  expect(entries).toContain(uppercase);

  const target = await normalizeTarget(paths.repository, [source]);
  const scope = target.paths[0]!;
  await writeFile(
    join(paths.repository, scope, "untracked.ts"),
    "export {};\n",
  );
  const mixedInventory = [
    scope + "/app.ts",
    scope + "/build/tracked.ts",
    scope + "/untracked.ts",
  ];
  expect(await scopedInventory(paths, scope)).toEqual(mixedInventory);
  const inventory = await scopedInventory(paths, ".");
  const physical = await Promise.all(
    inventory.map((p) => realpath(join(paths.repository, p))),
  );
  expect(physical.sort()).toEqual(
    [".gitignore", ...repositoryFiles, ...mixedInventory]
      .map((p) => join(paths.repository, p))
      .sort(),
  );
  const proposed = { components: [{ name: "Source", paths: [source] }] };
  const other = {
    name: "Other files",
    paths: [".gitignore", "apps", "package.json", "shared"],
  };
  expect(
    await planComponents(paths.repository, {
      codex: fakeCodex(() => proposed),
    }),
  ).toEqual({
    components: [{ name: "Source", paths: [scope] }, other],
  });

  if (entries.includes(source)) {
    await writeFile(
      join(paths.repository, uppercase, "app.ts"),
      "export {};\n",
    );
    expect(await scopedInventory(paths, source)).toEqual(mixedInventory);
    expect(await scopedInventory(paths, uppercase)).toEqual([
      uppercase + "/app.ts",
    ]);
    const separate = { name: "Separate source", paths: [uppercase] };
    expect(
      await planComponents(paths.repository, {
        codex: fakeCodex(() => ({
          components: [...proposed.components, separate],
        })),
      }),
    ).toEqual({ components: [...proposed.components, separate, other] });
  }
});

test("retains tracked Unicode aliases when scoped Git matching is incomplete", async () => {
  const paths = await fixture();
  const source = "sourcé";
  const uppercase = source.toUpperCase();
  await writeIgnoredBuildTree(paths.repository, source);
  const nonCased = "项目api";
  await mkdir(join(paths.repository, nonCased));
  await writeFile(join(paths.repository, nonCased, "app.ts"), "export {};\n");
  git(paths.repository, "init", "-q");
  git(paths.repository, "config", "core.autocrlf", "false");
  git(paths.repository, "add", "--force", ".");
  expect(await scopedInventory(paths, nonCased)).toEqual([
    nonCased + "/app.ts",
  ]);
  await rename(
    join(paths.repository, source),
    join(paths.repository, "renaming"),
  );
  await rename(
    join(paths.repository, "renaming"),
    join(paths.repository, uppercase),
  );
  const aliases =
    (await realpath(join(paths.repository, source)).catch(
      nullIfMissingFile,
    )) !== null;
  await writeFile(
    join(paths.repository, uppercase, "untracked.ts"),
    "export {};\n",
  );
  const selected = [
    uppercase + "/app.ts",
    uppercase + "/untracked.ts",
    ...(aliases ? [uppercase + "/build/tracked.ts"] : []),
  ].sort();
  const inventory = await scopedInventory(paths, uppercase);
  const ids = (files: string[]) =>
    Promise.all(
      files.map(async (file) => {
        const { dev, ino } = await stat(join(paths.repository, file), {
          bigint: true,
        });
        return `${dev}:${ino}`;
      }),
    );
  expect((await ids(inventory)).sort()).toEqual((await ids(selected)).sort());
});

test("rejects unsafe or overlapping proposed model scopes", async () => {
  const paths = await fixture();
  const proposed = { components: [{ name: "Apps", paths: ["apps"] }] };
  for (const [plan, error] of [
    [
      { components: [{ name: "outside", paths: ["../"] }] },
      "outside the repository",
    ],
    [
      { components: [components[0], ...proposed.components] },
      "overlapping paths",
    ],
  ] as const) {
    await expect(
      planComponents(paths.repository, { codex: fakeCodex(() => plan) }),
    ).rejects.toThrow(error);
  }
});

test("CLI writes a reusable component plan with safe replay options", async () => {
  const paths = await fixture();
  const result = await cli(
    paths,
    [
      "--component",
      "apps/api",
      "--plan-only",
      "--auth",
      "api-key",
      "--workers=2",
      "--max-total-cost=3",
      "--max-cost",
      "1.5",
      "--codex",
      'model_providers.example.http_headers.Example="synthetic-header"',
    ],
    { environment: {}, createSecurity: throwing("unexpected scan") },
  );
  expect(result.code, result.stderr).toBe(0);
  expect(await readJson(join(paths.outputDir, "components.json"))).toEqual({
    components: [{ name: "apps/api", paths: ["apps/api"] }],
  });
  const plan = JSON.parse(result.stdout);
  expect(plan.planPath).toBe(join(paths.outputDir, "components.json"));
  expect(plan.nextCommand).toContain("codex-security scan-components");
  expect(plan.nextCommand).toContain("--components-file");
  expect(plan.nextCommand).toContain(join(paths.outputDir, "results"));
  expect(plan.nextCommand).toContain("--auth api-key");
  expect(plan.nextCommand).toContain("--workers 2");
  expect(plan.nextCommand).toContain("--max-cost 1.5");
  expect(plan.nextCommand).toContain("--max-total-cost 3");
  expect(plan.nextCommandNote).toContain("--codex");
  expect(result.stdout + result.stderr).not.toContain("synthetic-header");
  const replay = ["--components-file", plan.planPath, "--plan-only"];
  const destination = { ...paths, outputDir: join(paths.outputDir, "results") };
  const copy = await cli(destination, replay);
  expect(copy.code, copy.stderr).toBe(0);
  const next = JSON.parse(copy.stdout);
  expect(next.nextCommandNote).toBeUndefined();
  expect(next.planPath).toBe(join(destination.outputDir, "components.json"));
  expect(await readJson(next.planPath)).toEqual(await readJson(plan.planPath));
  const occupied = await cli(destination, replay);
  expect(occupied.code).toBe(2);
  expect(occupied.stderr).toContain(
    "Choose a new or empty directory with --output-dir",
  );
});

test.each([
  ["auto", undefined],
  ["auto", "daybreak_blue"],
  ["chatgpt", "daybreak_blue"],
] as const)(
  "headless CLI forwards %s auth and program %p and reports warnings from each stage",
  async (auth, program) => {
    const paths = await fixture();
    const environment = {
      OPENAI_API_KEY: "synthetic-openai-key",
      CODEX_API_KEY: "synthetic-codex-key",
      CODEX_HOME: join(paths.root, "synthetic-home"),
    };
    const expectedEnvironment =
      auth === "chatgpt" ? { CODEX_HOME: environment.CODEX_HOME } : environment;
    const result = await cli(
      paths,
      [
        "--auto",
        "--headless",
        ...(program ? ["--cyber-access-program", program] : []),
        ...(auth === "auto" ? [] : ["--auth", auth]),
      ],
      {
        ...dependencies({ currentDirectory: paths.root, environment }),
        planComponents: async (_repository, options) => {
          expect(options?.surface).toBe("cli");
          expect(options?.auth).toBe(auth);
          expect(options?.cyberAccessProgram).toBe(program);
          expect(options?.environment).toEqual(expectedEnvironment);
          options?.onWarning?.("planning warning");
          return { components: pair };
        },
        createSecurity: client(async (repository, options) => {
          expect(options.auth).toBe(auth);
          expect(options.cyberAccessProgram).toBe(program);
          options.onWarning?.("scan warning");
          return completed(repository, options);
        }),
        matchFindings: async (_input, options) => {
          expect(options?.auth).toBe(auth);
          expect(options?.cyberAccessProgram).toBe(program);
          expect(options?.environment).toEqual(expectedEnvironment);
          options?.onWarning?.("matching warning");
          return noMatches;
        },
      },
    );
    expect(result.code).toBe(0);
    expect(environment.OPENAI_API_KEY).toBe("synthetic-openai-key");
    expect(result.stderr).toContain("warning: planning warning");
    expect(result.stderr).toContain("API | warning: scan warning");
    expect(result.stderr).toContain("Web | warning: scan warning");
    expect(result.stderr).toContain("warning: matching warning");
  },
);

test.each([
  ["fireworks", "chatgpt", "inline"],
  ["openrouter", "api-key", "codex_home"],
] as const)(
  "component planning honors command authentication for %s with %s selection via %s",
  async (provider, auth, homeKey) => {
    const paths = await fixture();
    const sourceHome =
      homeKey === "inline" ? undefined : join(paths.root, "home");
    if (sourceHome !== undefined) {
      await mkdir(sourceHome);
      await writeFile(
        join(sourceHome, "review.config.toml"),
        `model = "synthetic-component-model"
model_provider = "${provider}"
[model_providers.${provider}.auth]
command = "synthetic-auth-helper"
`,
      );
    }
    const plan = mock(async () => ({ components }));
    const result = await scan(paths, {
      components: undefined,
      auto: true,
      planOnly: true,
      environment: sourceHome === undefined ? {} : { [homeKey]: sourceHome },
      config: {
        codexOverrides:
          sourceHome === undefined
            ? {
                model_provider: provider,
                model_providers: {
                  [provider]: { auth: { command: "synthetic-auth-helper" } },
                },
              }
            : { profile: "review" },
      },
      scanOptions: { auth },
      planComponents: plan,
    });
    expect(result.total).toBe(components.length);
    expect(plan).toHaveBeenCalledTimes(1);
  },
);

const isolationTest =
  "concurrent Deep and standard component scans use independent child credentials and worker settings";
test(isolationTest, async () => {
  if (runTestInSubprocess(import.meta.path, isolationTest)) return;
  const originalEnvironment = { ...process.env };
  const node = nodeCommand().command;
  const ready = Promise.withResolvers<void>();
  let arrivals = 0;
  const spies = [
    spyOn(runtime, "bootstrapPlugin").mockImplementation(async () => {
      if (++arrivals === 2) ready.resolve();
      await ready.promise;
      return preparedRuntime("unused").plugin;
    }),
    spyOn(runtime, "probeCodexSandbox").mockImplementation(async () => {}),
    // The Node child below implements only `codex exec`.
    spyOn(deepScan, "readDeepScanParentConfig").mockImplementation(
      async ({ codexOptions }) => codexOptions.config ?? {},
    ),
    spyOn(runtime, "prepareScanArtifactRestorer").mockResolvedValue({
      restore: async () => {},
    }),
    spyOn(runtime, "runWorkbench").mockImplementation(
      async (_options, args, input) => mockWorkbench(args, input),
    ),
  ];
  try {
    const outcomes = await Promise.allSettled(
      (["deep", "standard"] as const).map(async (mode) => {
        const auth = mode === "deep" ? "api-key" : "chatgpt";
        const paths = await fixture();
        const preload = join(paths.root, "codex.mjs");
        const receipt = join(paths.root, "child.json");
        const environment = {
          ...Object.fromEntries(
            Object.entries(process.env).filter(([key]) =>
              /^(path|systemroot|comspec|temp|tmp|tmpdir)$/iu.test(key),
            ),
          ),
          OPENAI_API_KEY: `synthetic-${mode}-key`,
          CODEX_HOME: join(paths.root, "ambient-home"),
          CODEX_SECURITY_STATE_DIR: join(paths.root, "state"),
          CODEX_CLI_PATH: node,
          NODE_OPTIONS: `--import=${pathToFileURL(preload).href}`,
          SYNTHETIC_COMPONENT: mode,
        };
        const original = { ...environment };
        const storedAuthentication = {
          auth_mode: "chatgpt",
          synthetic_identity: mode,
        };
        await mkdir(environment.CODEX_HOME, { mode: 0o700 });
        await writeFile(
          join(environment.CODEX_HOME, "auth.json"),
          JSON.stringify(storedAuthentication),
        );
        await writeFile(
          preload,
          `
import {existsSync,readFileSync,writeFileSync} from "node:fs";
import {join} from "node:path";
for await(const chunk of process.stdin) {}
const auth=join(process.env.CODEX_HOME,"auth.json");
const config=process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
writeFileSync(${JSON.stringify(receipt)},JSON.stringify({
  home:process.env.CODEX_HOME,
  state:process.env.CODEX_SECURITY_STATE_DIR,
  key:process.env.CODEX_API_KEY??null,
  auth:existsSync(auth)?JSON.parse(readFileSync(auth,"utf8")):null,
  value:process.env.SYNTHETIC_COMPONENT,
  args:process.argv,
  workerConfig:config?readFileSync(config,"utf8"):null
}));
// Stop once the environment reaches the Codex child.
process.exit(1);
`,
        );
        const summary = await scan(paths, {
          components: [{ name: "Source", paths: ["."] }],
          createSecurity: undefined,
          environment,
          config: {
            pluginPath: PLUGIN_ROOT,
            codexOverrides: {
              shell_environment_policy: {
                set: { SYNTHETIC_COMPONENT: `worker-${mode}` },
              },
            },
          },
          scanOptions: { auth, mode },
        }).finally(ready.resolve);
        const saved = await readSummary(summary.summaryPath!);
        expect(await Bun.file(receipt).exists(), JSON.stringify(saved)).toBe(
          true,
        );
        const child = await readJson<{
          args: string[];
          workerConfig: string | null;
        }>(receipt);
        expect(saved.attemptId).toBeString();
        expect(requestMetadata(child.args)).toMatchObject({
          codex_security_parent_attempt_id: saved.attemptId,
          codex_security_operation_id: saved.components[0]?.operationId,
        });
        expect(child).toMatchObject({
          home: join(environment.CODEX_SECURITY_STATE_DIR, "codex-home"),
          state: environment.CODEX_SECURITY_STATE_DIR,
          key: auth === "api-key" ? environment.OPENAI_API_KEY : null,
          auth: auth === "chatgpt" ? storedAuthentication : null,
          value: mode,
        });
        if (mode === "deep") {
          ok(child.workerConfig !== null);
          expect(parseToml(child.workerConfig)).toMatchObject({
            worker_runtime: {
              shell_environment_policy: {
                set: { SYNTHETIC_COMPONENT: `worker-${mode}` },
              },
            },
          });
        } else expect(child.workerConfig).toBeNull();
        expect(environment).toEqual(original);
        expect(
          await readJson(join(environment.CODEX_HOME, "auth.json")),
        ).toEqual(storedAuthentication);
      }),
    );
    for (const outcome of outcomes)
      if (outcome.status === "rejected") throw outcome.reason;
    expect(arrivals).toBe(2);
    expect(Bun.deepEquals(process.env, originalEnvironment)).toBe(true);
  } finally {
    ready.resolve();
    for (const spy of spies) spy.mockRestore();
  }
});

test("CLI requires an explicitly selected API key before automatic planning", async () => {
  const paths = await fixture();
  const planComponentsMock = mock(resolving({ components }));
  const result = await cli(
    paths,
    ["--auto", "--plan-only", "--auth", "api-key"],
    {
      ...dependencies({ currentDirectory: paths.root, environment: {} }),
      planComponents: planComponentsMock,
    },
  );
  expect(result.code).toBe(2);
  expect(result.stderr).toContain("API-key authentication requires");
  expect(planComponentsMock).not.toHaveBeenCalled();
});

test("CLI forwards scan settings and accepts legacy scope notes", async () => {
  const paths = await fixture();
  const planFile = join(paths.root, "plan.json");
  await writeFile(
    planFile,
    `\uFEFF${JSON.stringify({ components: [components[0]] })}`,
  );
  const run = mock(async (repository: string, options: ScanOptions) => {
    return completed(repository, options, [], "partial");
  });
  const createSecurity = mock((_config: unknown) => client(run)());
  const result = await cli(
    paths,
    [
      "--components-file",
      planFile,
      "--model",
      "gpt-5.6-terra",
      "--effort",
      "high",
      "--max-cost",
      "2",
    ],
    {
      createSecurity,
    },
  );
  expect(result.code).toBe(0);
  expect(createSecurity.mock.lastCall?.[0]).toMatchObject({
    codexOverrides: { model: "gpt-5.6-terra", model_reasoning_effort: "high" },
  });
  expect(run.mock.lastCall?.[1]).toMatchObject({
    target: [join(paths.repository, "apps/api")],
    mode: "standard",
    maxCostUsd: 2,
  });
  expect(JSON.parse(result.stdout)).toMatchObject({
    completed: 1,
  });
});

test("CLI reports a later matching failure and preserves earlier confirmed groups", async () => {
  const paths = await fixture();
  const failure = "Authorization: Bearer SYNTHETIC_MATCH_SECRET_123";
  let calls = 0;
  const result = await cli(
    paths,
    [
      "--component",
      "apps/api",
      "--component",
      "apps/web",
      "--component",
      "shared",
      "--model",
      "gpt-5.6-terra",
      "--effort",
      "high",
    ],
    {
      createSecurity: client(),
      matchFindings: async ({ before, after }, options) => {
        calls++;
        expect(options?.config?.codexOverrides).toMatchObject({
          model: "gpt-5.6-terra",
          model_reasoning_effort: "high",
        });
        if (calls === 2) throw new Error(failure);
        return {
          matches: [match([before[0]!.occurrenceId], [after[0]!.occurrenceId])],
          uncertain: [],
        };
      },
    },
  );
  expect(result.code).toBe(2);
  const saved = await readFindings(join(paths.outputDir, "findings.json"));
  expect(groups(saved)).toEqual([["apps/api", "apps/web"], ["shared"]]);
  expect(saved.deduplication.error).toBe(failure);
  expect(JSON.parse(result.stdout)).toMatchObject({
    completed: 3,
    failed: 0,
    deduplication: { status: "failed", error: failure, confirmedGroups: 1 },
  });
});

test("requires exactly one component source before opening files or planning", async () => {
  const paths = await fixture();
  const planComponents = mock(throwing("Unexpected planning"));
  for (const selection of [
    { components: undefined },
    { auto: true, planComponents },
  ])
    await expect(scan(paths, selection)).rejects.toThrow(
      "Choose exactly one of components or automatic planning",
    );
  const conflict = await cli(paths, [
    "--component",
    "apps/api",
    "--components-file",
    "missing.json",
  ]);
  expect(conflict.code).toBe(2);
  expect(conflict.stderr).toContain(
    "Choose exactly one of --component, --components-file, or --auto",
  );
  expect(planComponents).not.toHaveBeenCalled();
});

(process.platform === "win32" ? test.skip : test)(
  "component inventory excludes checkout-local Git when planning a subdirectory",
  async () => {
    const paths = await fixture();
    git(paths.repository, "init", "-q");
    const actualGit = Bun.which("git")!;
    const bin = join(paths.repository, "bin");
    const marker = join(paths.root, "local-git-called");
    await mkdir(bin);
    await writeFile(
      join(bin, "git"),
      `#!/bin/sh\nprintf called > '${marker.replaceAll("'", `'"'"'`)}'\nexec '${actualGit.replaceAll("'", `'"'"'`)}' "$@"\n`,
      { mode: 0o700 },
    );
    const previous = process.env["PATH"];
    process.env["PATH"] = bin + delimiter + previous;
    try {
      const plan = await planComponents(join(paths.repository, "apps", "api"), {
        codex: fakeCodex(() => ({
          components: [{ name: "Source", paths: ["."] }],
        })),
      });
      expect(plan.components).toHaveLength(1);
      expect(await stat(marker).catch(() => null)).toBeNull();
    } finally {
      if (previous === undefined) delete process.env["PATH"];
      else process.env["PATH"] = previous;
    }
  },
);
test("a component cannot raise its own invocation limit", async () => {
  const { TestClient, measuredScanUsage, mockWorkbench } =
    await import("./support/api-client.js");
  const { codexFactory, scanRuntimeDependencies } =
    await import("./support/api-events.js");
  const { setTimeout: delay } = await import("node:timers/promises");
  const paths = await fixture();
  const codexHome = join(paths.root, "home"),
    dir = join(paths.outputDir, "component-1");
  await mkdir(codexHome);
  let measured = 900,
    observed = false,
    raised = 0,
    continued = false;
  // Structurally assignable even though the component type does not expose the callback.
  const common: ScanOptions = {
    maxCostUsd: 0.005,
    onBudgetApproaching: () => 0.02,
  };
  const result = await scan(paths, {
    components: pair.slice(0, 1),
    maxTotalCostUsd: 0.005,
    scanOptions: common,
    createSecurity: () =>
      TestClient.withDependencies({
        ...scanRuntimeDependencies(codexHome, dir),
        prepareOutputDir: async () => {
          await mkdir(dir, { recursive: true });
          return dir;
        },
        runWorkbench: async (_opts, args, input) => {
          if (args[0] === "set-scan-cost-limit")
            raised = Number(args[args.indexOf("--max-cost-usd") + 1]);
          if (args[0] === "read-scan-usage") {
            observed = true;
            return measuredScanUsage(measured, 0, 0);
          }
          return mockWorkbench(args, input);
        },
        createCodex: codexFactory(async (_input, { signal }) => ({
          events: (async function* () {
            yield { type: "thread.started" as const, thread_id: "scan-thread" };
            while (!observed) await delay(100, undefined, { signal });
            await delay(100, undefined, { signal });
            observed = false;
            measured = 3_000;
            while (!observed) await delay(100, undefined, { signal });
            await delay(100, undefined, { signal });
            continued = true;
            throw new Error(
              "Synthetic stream deliberately stopped after second budget poll",
            );
          })(),
        })),
      }),
  });
  const receipt = (await readSummary(result.summaryPath!)).components[0]!;
  expect(receipt.measurement?.cost?.estimatedUsd).toBe(0.015);
  expect(raised).toBe(0);
  expect(continued).toBe(false);
});
test("an inherited total budget caps the component worker", async () => {
  const paths = await fixture();
  const limits: (number | undefined)[] = [];
  class Batch {
    get maxTotalCostUsd() {
      return 1;
    }
  }
  await runComponentScans(
    Object.assign(new Batch(), paths, {
      components: pair.slice(0, 1),
      createSecurity: client(async (repo, options) => {
        limits.push(options.maxCostUsd);
        return completed(repo, options);
      }),
    }),
  );
  expect(limits).toEqual([1]);
});

test("component scans read per-scan limits and policy once, including inherited getters", async () => {
  const paths = await fixture();
  const seen: ScanOptions[] = [];
  const reads = { options: 0, mock: 0, limit: 0, severity: 0 };
  class Settings {
    get mock() {
      reads.mock++;
      return false;
    }
    get maxCostUsd() {
      reads.limit++;
      return 0.125;
    }
    get failureSeverity() {
      reads.severity++;
      return "high" as const;
    }
  }
  const result = await runComponentScans({
    ...paths,
    components: pair.slice(0, 1),
    maxTotalCostUsd: 1,
    get scanOptions() {
      reads.options++;
      return new Settings();
    },
    createSecurity: client(async (repo, options) => {
      seen.push(options);
      return completed(repo, options);
    }),
  });
  expect(seen).toMatchObject([{ maxCostUsd: 0.125, failureSeverity: "high" }]);
  expect(result.policyFailed).toBe(true);
  expect(reads).toEqual({ options: 1, mock: 1, limit: 1, severity: 1 });
});

test("plan and completion observers cannot rewrite the caller's policy or result", async () => {
  const paths = await fixture();
  const settings = {
    maxCostUsd: 0.125,
    failureSeverity: "high" as "high" | "critical",
    excludePaths: ["examples"],
  };
  const seen: ScanOptions[] = [];
  const result = await scan(paths, {
    components: pair.slice(0, 1),
    maxTotalCostUsd: 1,
    scanOptions: settings,
    onPlan([receipt]) {
      receipt!.maxCostUsd = 1;
      this.scanOptions!.failureSeverity = "critical";
      this.scanOptions!.postScanPrompt = "Extra unpriced work";
      this.scanOptions!.postScanPromptFile = "extra.md";
      settings.maxCostUsd = 1;
      settings.excludePaths.length = 0;
    },
    createSecurity: client(async (repo, options) => {
      seen.push(options);
      return completed(repo, options);
    }),
    onComplete(summary) {
      summary.policyFailed = false;
      summary.deduplication!.confirmedGroups = 9;
    },
  });
  expect(seen).toMatchObject([
    { maxCostUsd: 0.125, failureSeverity: "high", excludePaths: ["examples"] },
  ]);
  expect(seen[0]?.postScanPrompt).toBeUndefined();
  expect(seen[0]?.postScanPromptFile).toBeUndefined();
  expect(settings).toMatchObject({ postScanPrompt: "Extra unpriced work" });
  expect(result.policyFailed).toBe(true);
  expect(result.deduplication?.confirmedGroups).toBe(0);
});

test("post-scan work uses the policy selected before dispatch", async () => {
  const paths = await fixture();
  let matched = false;
  const attached: (string | undefined)[] = [];
  const opts: ComponentScanOptions = {
    ...paths,
    components: pair,
    workers: 1,
    maxTotalCostUsd: 1,
    scanOptions: {},
    createSecurity: client(async (repo, o) => {
      attached.push(o.postScanPrompt);
      return completed(repo, o);
    }),
    matchFindings: async () => {
      matched = true;
      return noMatches;
    },
  };
  const pending = runComponentScans(opts);
  // Caller reuses the object to prepare settings for a subsequent invocation.
  delete opts.maxTotalCostUsd;
  opts.scanOptions!.postScanPrompt = "Do unpriced work";
  await pending;
  expect(attached).toEqual([undefined, undefined]);
  expect(matched).toBe(false);
});

test.each(["measurement", "event", "progress", "cost", "usage"] as const)(
  "%s observer cannot change saved partial evidence",
  async (source) => {
    const paths = await fixture();
    const priced = measurementFromUsage(
      { input_tokens: 3_000, output_tokens: 0, cache_write_input_tokens: 0 },
      "gpt-5.6-sol",
    );
    const partial = {
      ...priced,
      coverage: "partial" as const,
      missingThreadCount: 1,
    };
    const mutate = (value: unknown) => {
      const m = value as any;
      m.coverage = "complete";
      m.missingThreadCount = 0;
      m.cost.estimatedUsd = 0;
    };
    let second = false;
    const result = await scan(paths, {
      components: pair,
      workers: 1,
      maxTotalCostUsd: 0.01,
      createSecurity: client(async (repo, o) => {
        if (scope(repo, o) === "apps/web") second = true;
        const reading = structuredClone(partial);
        o.onCost?.(reading.cost!);
        o.onUsage?.(reading.usage!);
        o.onMeasurement?.(reading);
        throw Error("Synthetic disconnect");
      }),
      scanOptions: source === "measurement" ? { onMeasurement: mutate } : {},
      onScanEvent: (e) => {
        if (source === "event" && e.type === "measurement") mutate(e.value);
        if (source === "cost" && e.type === "cost")
          Object.assign(e.value, { estimatedUsd: 0 });
        if (source === "usage" && e.type === "usage")
          Object.assign(e.value, { total_tokens: 0 });
      },
      onProgress: (r) => {
        if (source === "progress" && r.measurement) mutate(r.measurement);
      },
    });
    const saved = (await readSummary(result.summaryPath!)).components;
    expect(second).toBe(false);
    expect(saved[0]?.measurement).toEqual(partial);
    expect(saved[0]?.cost).toBeUndefined();
  },
);
test.each([1, 1.5, 2])(
  "interim measurements immediately charge excess %p",
  async (estimate) => {
    const paths = await fixture();
    const seen: number[] = [];
    const third = Promise.withResolvers<void>();
    const priced = measurementFromUsage(
      {
        input_tokens: 200_000 * estimate,
        output_tokens: 0,
        cache_write_input_tokens: 0,
      },
      "gpt-5.6-sol",
    );
    const partial = {
      ...priced,
      coverage: "partial" as const,
      missingThreadCount: 1,
    };
    const result = await scan(paths, {
      workers: 2,
      maxTotalCostUsd: 3,
      createSecurity: client(async (repo, o) => {
        seen.push(o.maxCostUsd!);
        if (scope(repo, o) === "apps/api") {
          await Promise.resolve();
          o.onMeasurement?.(partial);
          o.onMeasurement?.(partial);
          await third.promise;
          o.onMeasurement?.(measurement); // missing price later must not refund the excess
          throw Error("synthetic disconnect");
        }
        return completed(repo, o, []);
      }),
      onProgress(r) {
        if (r.paths.includes("shared")) third.resolve();
      },
    });
    const saved = (await readSummary(result.summaryPath!)).components;
    const expected = estimate === 2 ? [1, 1] : [1, 1, 2 - estimate];
    expect(seen).toEqual(expected);
    expect(saved[0]?.cost).toBeUndefined();
    expect(saved[2]?.notStarted).toBe(estimate === 2 ? true : undefined);
  },
);
