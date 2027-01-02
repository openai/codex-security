import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import {
  linkSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { parse } from "yaml";
import {
  argumentsFor,
  runCliInstallation,
  runWorkflowScript,
} from "./support/workflow-script.js";

interface Step {
  name?: string;
  task?: string;
  checkout?: string;
  condition?: string;
  fetchDepth?: number;
  persistCredentials?: boolean;
  continueOnError?: boolean;
  env?: Record<string, string | Record<string, string>>;
  inputs?: Record<string, string | boolean>;
}

const pipeline = parse(
  readFileSync(
    new URL(
      "../../../examples/azure-pipelines/azure-pipelines.yml",
      import.meta.url,
    ),
    "utf8",
  ),
) as {
  trigger: string;
  parameters: { name: string; default: unknown; values?: string[] }[];
  resources: { repositories: { repository: string; trigger: string }[] };
  jobs: {
    continueOnError?: boolean;
    variables: Record<string, string>;
    steps: (Step | Record<string, Step[]>)[];
  }[];
};
const job = pipeline.jobs[0]!;
const steps = job.steps.flatMap((step) =>
  step.task || step.checkout ? [step] : Object.values(step).flat(),
) as Step[];
const scan = steps.find((step) => step.name === "runScan")!;
const sarif = steps.find((step) => step.name === "exportSarif")!;
const collect = steps.find((step) => step.name === "stageReports")!;
const temporaryDirectories = createTemporaryDirectoriesSync(true);

afterEach(temporaryDirectories.cleanup);

test("sets up Python only for a legacy CLI", () => {
  const install = steps.find((step) => step.name === "installCli")!;
  const setup = steps.find((step) => step.task === "UsePythonVersion@0")!;
  expect(steps.indexOf(setup)).toBeGreaterThan(steps.indexOf(install));
  expect(setup.condition).toBe(
    "and(succeeded(), eq(variables['legacyCli'], 'true'))",
  );
  for (const legacy of [false, true]) {
    const result = runCliInstallation(
      temporaryDirectories.create("azure install "),
      String(install.inputs!["script"]),
      legacy,
    );
    expect(result.status, result.stderr).toBe(0);
    expect(
      result.stdout.includes("##vso[task.setvariable variable=legacyCli]true"),
    ).toBe(legacy);
  }
});

function runStep(
  step: Step,
  overrides: Record<string, string> = {},
  scanFiles: string[] = [],
) {
  const directory = temporaryDirectories.create("codex azure example ");
  mkdirSync(join(directory, "repository with spaces"));
  if (step !== scan) {
    mkdirSync(join(directory, "scan"));
    mkdirSync(join(directory, "reports"));
  }
  for (const file of scanFiles)
    writeFileSync(join(directory, "scan", file), "synthetic fixture");
  // Git Bash accepts forward-slash drive paths on Windows.
  const root = directory.replaceAll("\\", "/");
  const script = step.inputs?.["inlineScript"] ?? step.inputs?.["script"];
  const result = runWorkflowScript(
    directory,
    // A restrictive parent umask would hide a missing umask in the scan step.
    step === scan ? `umask 022\n${script}` : script,
    {
      ARGUMENTS_PATH: `${root}/arguments`,
      TARGET_DIRECTORY: `${root}/repository with spaces`,
      SCAN_DIRECTORY: `${root}/scan`,
      REPORT_DIRECTORY: `${root}/reports`,
      SCAN_MODE: "full",
      BASE_REVISION: "",
      FAIL_ON_SEVERITY: "none",
      ...overrides,
    },
    [], // Azure inline Bash does not enable errexit or pipefail.
  );
  return { ...result, directory, root };
}

test("runs a report-only full scan outside the target checkout", () => {
  const result = runStep(scan, { BASE_REVISION: "$(unused)" });
  expect(result.status).toBe(0);
  if (process.platform !== "win32") {
    const reports = join(result.directory, "reports");
    expect(statSync(reports).mode & 0o777).toBe(0o700);
    for (const name of ["scan.log", "result.json"])
      expect(statSync(join(reports, name)).mode & 0o777).toBe(0o600);
  }
  expect(result.stdout).toContain(
    "##vso[task.setvariable variable=scanExitCode]0\n",
  );
  expect(argumentsFor(result.directory)).toEqual([
    "scan",
    `${result.root}/repository with spaces`,
    "--provider",
    "amazon-bedrock",
    "--model",
    "example.model",
    "--mode",
    "standard",
    "--effort",
    "high",
    "--codex",
    'responses_api_metadata.codex_security_integration="azure_pipelines"',
    "--output-dir",
    `${result.root}/scan`,
    "--json",
  ]);
});

test("only binds the revision in the macro-free diff branch", () => {
  const guard =
    "${{ if and(eq(parameters.scanMode, 'diff'), not(contains(parameters.baseRevision, '$('))) }}";
  expect(scan.env).toMatchObject({
    [guard]: { BASE_REVISION: "${{ parameters.baseRevision }}" },
    "${{ else }}": { BASE_REVISION: "" },
  });
  // The guard and its binding must be the only uses of the raw parameter.
  expect(
    JSON.stringify(pipeline).match(/parameters\.baseRevision/g),
  ).toHaveLength(2);
  expect(scan.env).not.toHaveProperty("BASE_REVISION");
});

test.each(["HEAD^", "a".repeat(40), "revision with spaces; `exit 99`"])(
  "passes diff revision %s literally",
  (base) => {
    const result = runStep(scan, { SCAN_MODE: "diff", BASE_REVISION: base });
    expect(result.status).toBe(0);
    expect(argumentsFor(result.directory).slice(-2)).toEqual(["--diff", base]);
  },
);

test("keeps the CLI diagnostic for an unknown ref", () => {
  const base = "refs/heads/missing";
  const message = `Unknown revision '${base}'\n`;
  const result = runStep(scan, {
    SCAN_MODE: "diff",
    BASE_REVISION: base,
    MOCK_EXIT_CODE: "2",
    MOCK_STDERR: message,
  });
  expect(result.status).toBe(2);
  expect(argumentsFor(result.directory).slice(-2)).toEqual(["--diff", base]);
  expect(readFileSync(join(result.directory, "reports/scan.log"), "utf8")).toBe(
    message,
  );
});

test("rejects a withheld or empty diff revision without invoking the CLI", () => {
  const result = runStep(scan, { SCAN_MODE: "diff" });
  const files = readdirSync(result.directory);
  for (const path of ["arguments", "scan", "reports"])
    expect(files).not.toContain(path);
  expect(result.status).toBe(2);
  expect(result.stdout).toBe("");
  expect(result.stderr).toBe(
    "Diff scans require a nonempty base revision without Azure macros.\n",
  );
});

test("refuses an existing report directory before opening scan output", () => {
  const reports = temporaryDirectories.create("azure existing ");
  const log = join(reports, "scan.log");
  writeFileSync(log, "previous diagnostic");
  const result = runStep(scan, {
    SCAN_MODE: "diff",
    BASE_REVISION: "HEAD^",
    REPORT_DIRECTORY: reports.replaceAll("\\", "/"),
  });
  expect(result.status).not.toBe(0);
  expect(result.stdout).toBe("");
  expect(readdirSync(result.directory)).not.toContain("arguments");
  expect(readdirSync(reports)).toEqual(["scan.log"]);
  expect(readFileSync(log, "utf8")).toBe("previous diagnostic");
});

const diagnostic = "##vso[task.setvariable variable=synthetic]unexpected\n";

test.each([
  ["full", "none", 0],
  ["diff", "none", 0],
  ["diff", "high", 1],
  ["full", "high", 2],
  ["full", "high", 130],
] as const)(
  "%s scan with threshold %s keeps diagnostics out of the agent log and returns %p",
  (mode, threshold, status) => {
    const base = "revision with spaces; `exit 99`";
    const result = runStep(scan, {
      MOCK_STDERR: diagnostic,
      MOCK_EXIT_CODE: String(status),
      SCAN_MODE: mode,
      BASE_REVISION: base,
      FAIL_ON_SEVERITY: threshold,
    });
    expect(result.status).toBe(status);
    expect(argumentsFor(result.directory)).toEqual([
      "scan",
      `${result.root}/repository with spaces`,
      "--provider",
      "amazon-bedrock",
      "--model",
      "example.model",
      "--mode",
      "standard",
      "--effort",
      "high",
      "--codex",
      'responses_api_metadata.codex_security_integration="azure_pipelines"',
      "--output-dir",
      `${result.root}/scan`,
      "--json",
      ...(mode === "diff" ? ["--diff", base] : []),
      ...(threshold === "none" ? [] : ["--fail-on-severity", threshold]),
    ]);
    expect(result.stdout).toBe(
      `##vso[task.setvariable variable=scanExitCode]${status}\n`,
    );
    expect(result.stderr).toBe("");
    const reports = join(result.directory, "reports");
    expect(readFileSync(join(reports, "result.json"), "utf8")).toBe(
      '{"mock":true}\n',
    );
    expect(readFileSync(join(reports, "scan.log"), "utf8")).toBe(diagnostic);
  },
);

function exportSarif(status: number) {
  const result = runStep(sarif, {
    MOCK_STDERR: diagnostic,
    MOCK_EXIT_CODE: String(status),
  });
  expect(result.stderr).toBe("");
  expect(
    readFileSync(join(result.directory, "reports/export.log"), "utf8"),
  ).toBe('{"mock":true}\n' + diagnostic);
  return result;
}

test("exports fingerprints and only signals readiness after a successful export", () => {
  const result = exportSarif(0);
  expect(result.status).toBe(0);
  expect(argumentsFor(result.directory)).toEqual([
    "export",
    `${result.root}/scan`,
    "--export-format",
    "sarif",
    "--source-root",
    `${result.root}/repository with spaces`,
    "--output",
    `${result.root}/reports/results.sarif`,
  ]);
  expect(result.stdout).toBe(
    "##vso[task.setvariable variable=sarifReady]true\n",
  );
  const failed = exportSarif(2);
  expect(failed.status).toBe(2);
  expect(failed.stdout).toBe("");
  expect(sarif.condition).toBe(
    "and(succeededOrFailed(), in(variables['scanExitCode'], '0', '1'))",
  );
  const publisher = steps.find(
    (step) => step.task === "AdvancedSecurity-Publish@1",
  )!;
  expect(publisher.condition).toBe(
    "and(succeededOrFailed(), eq(variables['sarifReady'], 'true'), eq(variables['reportsReady'], 'true'))",
  );
  expect(steps.indexOf(publisher)).toBeGreaterThan(steps.indexOf(collect));
});

// The Ubuntu staging step uses POSIX directory descriptors.
const stageTest = test.skipIf(process.platform === "win32");
const reportsReady = "##vso[task.setvariable variable=reportsReady]true\n";

function stage(ready: boolean, env: Record<string, string>, files?: string[]) {
  const result = runStep(collect, env, files);
  expect(result.status === 0, result.stderr).toBe(ready);
  expect(result.stdout).toBe(ready ? reportsReady : "");
  return env["REPORT_DIRECTORY"] ?? join(result.directory, "reports");
}

stageTest("retains only the selected reports", () => {
  const reports = ["findings.json", "report.md", "scan-manifest.json"];
  const output = stage(true, {}, [
    ...reports,
    "auth.json",
    "transcript.jsonl",
    "workbench.sqlite3",
  ]);
  expect(readdirSync(output).sort()).toEqual(reports);
  expect(readdirSync(stage(true, {}))).toEqual([]);
});

stageTest("skips linked reports and retains valid partial scan output", () => {
  const root = temporaryDirectories.create("azure partial ");
  const scanDir = join(root, "scan");
  mkdirSync(scanDir);
  const marker = join(root, "outside");
  writeFileSync(marker, "outside marker");
  symlinkSync(marker, join(scanDir, "report.md"));
  linkSync(marker, join(scanDir, "scan-manifest.json"));
  writeFileSync(join(scanDir, "findings.json"), "[]");

  const reports = stage(true, { SCAN_DIRECTORY: scanDir });
  expect(readdirSync(reports)).toEqual(["findings.json"]);
  expect(readFileSync(join(reports, "findings.json"), "utf8")).toBe("[]");
});

stageTest(
  "refuses linked scan and report directories, including a linked scan parent",
  () => {
    const root = temporaryDirectories.create("azure linked ");
    const outside = join(root, "outside");
    const linked = join(root, "linked");
    mkdirSync(join(outside, "scan"), { recursive: true });
    symlinkSync(outside, linked);
    for (const SCAN_DIRECTORY of [linked, join(linked, "scan")])
      expect(readdirSync(stage(false, { SCAN_DIRECTORY }))).toEqual([]);

    const env = {
      SCAN_DIRECTORY: join(root, "missing"),
      REPORT_DIRECTORY: linked,
    };
    const result = runStep(scan, env);
    expect(result.status).not.toBe(0);
    expect(result.stdout).toBe("");
    stage(false, env);
    expect(readdirSync(outside)).toEqual(["scan"]);
  },
);

stageTest("checks existing output before publishing a partial run", () => {
  const reports = temporaryDirectories.create("azure diagnostics ");
  const env = {
    SCAN_DIRECTORY: join(reports, "missing"),
    REPORT_DIRECTORY: reports,
  };
  for (const name of ["scan.log", "result.json", "export.log"])
    writeFileSync(join(reports, name), "synthetic");
  stage(true, env);
  symlinkSync(join(reports, "result.json"), join(reports, "results.sarif"));
  stage(false, env);
});

stageTest("refuses unexpected output before staging", () => {
  const reports = temporaryDirectories.create("azure extra ");
  writeFileSync(join(reports, "other.json"), "{}");
  stage(false, { REPORT_DIRECTORY: reports }, ["report.md"]);
  expect(readdirSync(reports)).toEqual(["other.json"]);
});

test("publishes after a failed scan only if staging succeeds", () => {
  expect(collect.condition).toBe(
    "and(succeededOrFailed(), ne(variables['scanExitCode'], 'not-started'))",
  );
  const publish = steps.find(
    (step) => step.task === "PublishPipelineArtifact@1",
  )!;
  expect(publish.condition).toBe(
    "and(succeededOrFailed(), eq(variables['reportsReady'], 'true'))",
  );
});

test("uses the explicit target resource and keeps setup separate from scanning", () => {
  expect(pipeline.trigger).toBe("none");
  expect(pipeline.resources.repositories).toMatchObject([
    { repository: "target", trigger: "none" },
  ]);
  expect(job.variables["advancedsecurity.publish.repository"]).toBe(
    "$[ convertToJson(resources.repositories['target']) ]",
  );
  const checkout = steps.findIndex((step) => step.checkout === "target");
  expect(steps.findIndex((step) => step.name === "installCli")).toBeLessThan(
    checkout,
  );
  expect(steps[checkout]).toMatchObject({
    fetchDepth: 0,
    persistCredentials: false,
  });
  expect(scan.inputs?.["disableAutoCwd"]).toBe(true);
  const threshold = pipeline.parameters.find(
    ({ name }) => name === "failOnSeverity",
  );
  expect(threshold?.default).toBe("none");
  expect(threshold?.values).toEqual([
    "none",
    "low",
    "medium",
    "high",
    "critical",
  ]);
  expect(scan.env).toMatchObject({
    BEDROCK_MODEL_ID: "$(bedrockModelId)",
    SCAN_MODE: "${{ parameters.scanMode }}",
    FAIL_ON_SEVERITY: "${{ parameters.failOnSeverity }}",
  });
  expect(job.continueOnError ?? false).toBe(false);
  expect(scan.continueOnError ?? false).toBe(false);
  for (const step of steps) {
    expect(step.env ?? {}).not.toHaveProperty("SYSTEM_ACCESSTOKEN");
  }
});
