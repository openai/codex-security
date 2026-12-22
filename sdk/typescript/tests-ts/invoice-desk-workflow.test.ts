import { workflowBashCommand, writeSource } from "./support/shell.js";
import { runCliInstallation } from "./support/workflow-script.js";
import { releaseRunner } from "./support/release-runner.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import {
  workflow as loadWorkflow,
  expression,
  stepEnabled,
  type WorkflowStep,
} from "./support/workflow.js";

const workflow = loadWorkflow("invoice-desk-scan");
const job = workflow.jobs["scan"]!;
const steps = job.steps!;
const scan = steps.find((step) => step.id === "scan")!;
const sarif = steps.find(
  (step) => step.name === "Export completed findings as SARIF",
)!;
const metrics = steps.find(
  (step) => step.name === "Summarize and measure the scan",
)!;
const sourceSha = "a".repeat(40);
const temporaryDirectories = createTemporaryDirectoriesSync();

afterEach(temporaryDirectories.cleanup);

test("Invoice Desk uses the trusted SDK release version for the package cache and scan", () => {
  const directory = temporaryDirectories.create("invoice pin ");
  const env = join(directory, "env").replaceAll("\\", "/");
  const run = releaseRunner(directory, {}, { GITHUB_ENV: env });
  function pin(version: string) {
    writeSource(
      directory,
      "sdk/typescript/package.json",
      JSON.stringify({ version }),
    );
    return run(workflow, "target", "pin");
  }
  const result = pin("1.2.3");
  expect(result.status, result.stderr).toBe(0);
  expect(readFileSync(env, "utf8").trim()).toBe("CODEX_SECURITY_VERSION=1.2.3");
  const target = workflow.jobs["target"]!;
  const version = expression(target.outputs!["version"]!, {
    steps: { pin: result },
  });
  expect(
    expression(String(job.env!["CODEX_SECURITY_VERSION"]), {
      needs: { target: { outputs: { version } } },
    }),
  ).toBe("1.2.3");
  const populate = target.steps!.find(
    (step) => step.name === "Populate CLI package download cache",
  )!;
  const install = steps.find((step) => step.id === "install")!;
  expect(install.run).toBe(populate.run);
  const installed = runCliInstallation(directory, install.run!, false);
  expect(installed.status, installed.stderr).toBe(0);
  expect(pin("latest").status).not.toBe(0);
});

test("Invoice Desk cancels only duplicate scans of an eligible target revision", () => {
  expect(workflow.concurrency).toBeUndefined();
  expect(job.needs).toBe("target");

  const needs = (pr: string, sha: string) => ({
    target: { outputs: { pr, sha } },
  });
  expect(expression(job.if!, { needs: needs("7", "") })).toBe(false);
  expect(expression(job.if!, { needs: needs("7", sourceSha) })).toBe(true);
  const policy = job.concurrency!;
  expect(policy["cancel-in-progress"]).toBe(true);
  const group = (pr: string, sha: string) =>
    policy.group.replace(/\$\{\{(.*?)\}\}/g, (_, source: string) =>
      String(
        expression(source, {
          needs: needs(pr, sha),
          format: (template: string, value: string) =>
            template.replace("{0}", value),
        }),
      ),
    );
  const groups = new Set([
    group("7", sourceSha),
    group("7", "second"),
    group("8", sourceSha),
    group("", sourceSha),
    group("", "second"),
  ]);
  expect(groups.size).toBe(5);
});

function fixture() {
  const directory = temporaryDirectories.create("invoice workflow ");
  const bin = join(directory, "codex-security-cli/node_modules/.bin");
  mkdirSync(bin, { recursive: true });
  mkdirSync(join(directory, "invoice-desk"));
  writeFileSync(
    join(bin, "codex-security"),
    `#!/usr/bin/env bash
printf '%s\\0' "$@" > "$RUNNER_TEMP/arguments"
printf '%s\\n' "$MOCK_RESULT"
exit "$MOCK_EXIT_CODE"
`,
    { mode: 0o755 },
  );
  return directory;
}

function runStep(
  step: WorkflowStep,
  directory: string,
  overrides: Record<string, string> = {},
) {
  const root = directory.replaceAll("\\", "/");
  const result = spawnSync(
    workflowBashCommand(),
    ["--noprofile", "--norc", "-e", "-o", "pipefail", "-c", step.run!],
    {
      cwd: join(directory, "invoice-desk"),
      encoding: "utf8",
      env: {
        PATH: process.env["PATH"],
        SYSTEMROOT: process.env["SYSTEMROOT"],
        RUNNER_TEMP: root,
        GITHUB_OUTPUT: `${root}/outputs`,
        GITHUB_STEP_SUMMARY: `${root}/summary.md`,
        GITHUB_SHA: "b".repeat(40),
        SOURCE_SHA: sourceSha,
        PR_NUMBER: "7",
        ...workflow.env,
        CODEX_SECURITY_VERSION: "0.13.0",
        OPENAI_API_KEY: "synthetic-workflow-key",
        MOCK_EXIT_CODE: "0",
        MOCK_RESULT: '{"mock":true}',
        SCAN_EXIT_CODE: "0",
        SCAN_ELAPSED_SECONDS: "12",
        PREVIOUS_CACHE_HIT: "false",
        SCAN_CACHE_HIT: "true",
        ...overrides,
      },
    },
  );
  if (result.error) throw result.error;
  return { ...result, root };
}

function argumentsFor(directory: string) {
  return readFileSync(join(directory, "arguments"), "utf8")
    .split("\0")
    .slice(0, -1);
}

const read = (dir: string, name: string) =>
  readFileSync(join(dir, name), "utf8");
test("Invoice Desk runs a headless report-only scan at the trusted API endpoint and retains failures", () => {
  const directory = fixture();
  const result = runStep(scan, directory, {
    MOCK_EXIT_CODE: "2",
    OPENAI_BASE_URL: "https://untrusted.example/v1",
  });
  expect(result.status).toBe(2);
  expect(argumentsFor(directory)).toEqual([
    "scan",
    ".",
    "--provider",
    "openai",
    "--auth",
    "api-key",
    "--codex",
    'openai_base_url="https://us.api.openai.com/v1"',
    "--model",
    "gpt-5.6-sol",
    "--effort",
    "high",
    "--mode",
    "standard",
    "--headless",
    "--format",
    "json",
    "--output-dir",
    `${result.root}/invoice-desk-scan`,
  ]);

  expect(JSON.parse(read(directory, "invoice-desk-result.json"))).toEqual({
    mock: true,
  });
  expect(read(directory, "outputs")).toMatch(
    /^exit-code=2\nelapsed-seconds=\d+\n$/,
  );
});

test("Invoice Desk reports a missing key without invoking the scanner", () => {
  const directory = fixture();
  const result = runStep(scan, directory, { OPENAI_API_KEY: "" });
  expect(result.status).toBe(2);
  expect(existsSync(join(directory, "arguments"))).toBe(false);
  expect(existsSync(join(directory, "invoice-desk-result.json"))).toBe(false);
  expect(readFileSync(join(directory, "outputs"), "utf8")).toBe(
    "exit-code=2\nelapsed-seconds=0\n",
  );
});

test("Invoice Desk exports SARIF only for a completed report-only scan", () => {
  const directory = fixture();
  const result = runStep(sarif, directory);
  expect(result.status).toBe(0);
  expect(argumentsFor(directory)).toEqual([
    "export",
    `${result.root}/invoice-desk-scan`,
    "--export-format",
    "sarif",
    "--source-root",
    `${result.root}/invoice-desk`,
    "--output",
    `${result.root}/invoice-desk.sarif`,
  ]);
});

test("only completed scans export SARIF while failures still produce metrics", () => {
  const upload = steps.find(
    (step) => step.name === "Save reports and metrics",
  )!;
  const enabled = (code: string, cancelled = false) =>
    [sarif, metrics, upload].map((step) =>
      stepEnabled(
        step,
        { scan: { outputs: { "exit-code": code } } },
        cancelled,
      ),
    );
  expect(enabled("0")).toEqual([true, true, true]);
  expect(enabled("1")).toEqual([false, true, true]);
  expect(enabled("2")).toEqual([false, true, true]);
  expect(enabled("")).toEqual([false, false, false]);
  expect(enabled("0", true)).toEqual([false, false, false]);
  expect(upload.with?.["path"]).toContain(
    "${{ runner.temp }}/invoice-desk-metrics.json",
  );
});

const metricsSource = readFileSync(
  new URL("../../../.github/scripts/invoice-desk-metrics.mts", import.meta.url),
  "utf8",
);
function measure(dir: string, status: string) {
  return runStep(metrics, dir, {
    SCAN_EXIT_CODE: status,
    METRICS_SOURCE: metricsSource,
  });
}
const saved = (dir: string) =>
  JSON.parse(read(dir, "invoice-desk-metrics.json"));
const summary = (dir: string) => read(dir, "summary.md");

test("Invoice Desk stores the assessed scope, severity counts and measured cost", () => {
  const dir = fixture();
  mkdirSync(join(dir, "invoice-desk-scan"));
  const json = (name: string, value: unknown) =>
    writeFileSync(join(dir, name), JSON.stringify(value));
  const tokenUsage = {
    input_tokens: 23,
    output_tokens: 5,
    cached_input_tokens: 21,
    cache_write_input_tokens: 3,
  };
  const estimatedUsdRange = { min: 0.01, max: 0.02 };
  const scope = {
    includePaths: ["app/résumé/"],
    excludePaths: ["app/generated/"],
  };
  json("invoice-desk-result.json", {
    turn: { usage: tokenUsage },
    cost: { estimatedUsdRange },
  });
  json("invoice-desk-scan/findings.json", {
    findings: ["high", "high", "low"].map((level) => ({ severity: { level } })),
  });
  json("invoice-desk-scan/scan-manifest.json", { scan: { scope } });
  expect(measure(dir, "0").status).toBe(0);
  expect(saved(dir)).toMatchObject({
    schemaVersion: 2,
    cliVersion: "0.13.0",
    sourceSha,
    workflowSha: "b".repeat(40),
    pullRequest: 7,
    model: workflow.env!["INVOICE_DESK_MODEL"],
    mode: workflow.env!["INVOICE_DESK_MODE"],
    effort: workflow.env!["INVOICE_DESK_EFFORT"],
    completed: true,
    exitCode: 0,
    elapsedSeconds: 12,
    packageCacheReusedFromPreviousRun: false,
    packageCacheRestoredForScan: true,
    findings: 3,
    findingsBySeverity: { high: 2, low: 1 },
    scope,
    tokenUsage: {
      ...tokenUsage,
      cached_input_tokens: null,
      cache_write_input_tokens: null,
    },
    estimatedUsdRange,
    seedRecall: null,
  });
  expect(saved(dir)).not.toHaveProperty("coverage");
  expect(summary(dir)).toContain(sourceSha);
  expect(summary(dir)).toContain('"app/generated/"');
  expect(summary(dir)).toContain('"app/résumé/"');
  expect(summary(dir)).toContain(
    "Package cache reused from an earlier run: **false**.",
  );
  expect(read(dir, "invoice-desk-metrics.json")).toContain('"app/résumé/"');
});

test("Invoice Desk rejects misleading scope and severity but keeps scans with unavailable measurements", () => {
  const dir = fixture();
  const scan = join(dir, "invoice-desk-scan");
  mkdirSync(scan);
  const manifest = join(scan, "scan-manifest.json");
  const findings = join(scan, "findings.json");
  writeFileSync(manifest, '{"scan":{"scope":{"includePaths":true}}}');
  writeFileSync(findings, '{"findings":[]}');
  expect(measure(dir, "0").status).not.toBe(0);
  writeFileSync(manifest, '{"scan":{"scope":{}}}');
  writeFileSync(findings, '{"findings":[{"severity":{"level":null}}]}');
  expect(measure(dir, "0").status).not.toBe(0);
  writeFileSync(findings, '{"findings":[]}');
  writeFileSync(
    join(dir, "invoice-desk-result.json"),
    JSON.stringify({
      turn: { usage: { input_tokens: "lost", output_tokens: 17 } },
      cost: { estimatedUsdRange: { min: -1, max: false } },
    }),
  );
  expect(measure(dir, "0").status).toBe(0);
  expect(saved(dir)).toMatchObject({
    tokenUsage: { input_tokens: null, output_tokens: 17 },
    estimatedUsdRange: null,
  });
});

test("missing artifacts prevent success metrics and produce explicit unknowns on failure", () => {
  const dir = fixture();
  writeFileSync(join(dir, "invoice-desk-result.json"), "{}");
  expect(measure(dir, "0").status).not.toBe(0);
  expect(existsSync(join(dir, "invoice-desk-metrics.json"))).toBe(false);
  expect(existsSync(join(dir, "summary.md"))).toBe(false);
  const partial = Buffer.from('{"coverage":{"includePaths":["résumé');
  writeFileSync(join(dir, "invoice-desk-result.json"), partial.subarray(0, -1));
  expect(measure(dir, "2").status).toBe(0);
  expect(saved(dir)).toMatchObject({
    completed: false,
    exitCode: 2,
    findings: null,
    findingsBySeverity: {},
    scope: { includePaths: [], excludePaths: [] },
    tokenUsage: null,
    estimatedUsdRange: null,
  });
  expect(summary(dir)).toContain("did not complete");
});
