import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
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
  resources: { repositories: { repository: string; trigger: string }[] };
  jobs: {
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
const temporaryDirectories = createTemporaryDirectoriesSync();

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
  for (const child of ["repository with spaces", "scan", "reports"]) {
    mkdirSync(join(directory, child));
  }
  for (const file of scanFiles) {
    writeFileSync(join(directory, "scan", file), "synthetic fixture");
  }
  // Git Bash accepts forward-slash drive paths on Windows.
  const root = directory.replaceAll("\\", "/");
  const result = runWorkflowScript(
    directory,
    step.inputs?.["inlineScript"] ?? step.inputs?.["script"],
    {
      ARGUMENTS_PATH: `${root}/arguments`,
      TARGET_DIRECTORY: `${root}/repository with spaces`,
      SCAN_DIRECTORY: `${root}/scan`,
      REPORT_DIRECTORY: `${root}/reports`,
      SCAN_MODE: "full",
      BASE_REVISION: "HEAD^",
      FAIL_ON_SEVERITY: "none",
      ...overrides,
    },
    [], // Azure inline Bash does not enable errexit or pipefail.
  );
  return { ...result, directory, root };
}

test("runs a report-only full scan outside the target checkout", () => {
  const result = runStep(scan);
  expect(result.status).toBe(0);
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

// Model the runScan template branch before Azure expands task environment macros.
function revisionEnv(mode: "full" | "diff", base: string) {
  const branch =
    mode === "diff" && !base.includes("$(")
      ? "${{ if and(eq(parameters.scanMode, 'diff'), not(contains(parameters.baseRevision, '$('))) }}"
      : "${{ else }}";
  const env = scan.env!;
  const selected = env[branch];
  const template =
    env["BASE_REVISION"] ??
    (typeof selected === "object" && selected["BASE_REVISION"]);
  if (typeof template !== "string") throw new Error("Missing revision binding");
  const revision = template.replace(
    "${{ parameters.baseRevision }}",
    () => base,
  );
  return {
    SCAN_MODE: mode,
    BASE_REVISION: revision.replaceAll("$(SYNTHETIC)", "synthetic-marker"),
  };
}

test.each(["HEAD^", "a".repeat(40), "revision with spaces; `exit 99`"])(
  "passes diff revision %s literally",
  (base) => {
    const result = runStep(scan, revisionEnv("diff", base));
    expect(result.status).toBe(0);
    expect(argumentsFor(result.directory).slice(-2)).toEqual(["--diff", base]);
  },
);

test("keeps the CLI diagnostic for an unknown ref", () => {
  const base = "refs/heads/missing";
  const message = `Unknown revision '${base}'\n`;
  const result = runStep(scan, {
    ...revisionEnv("diff", base),
    MOCK_EXIT_CODE: "2",
    MOCK_STDERR: message,
  });
  expect(result.status).toBe(2);
  expect(argumentsFor(result.directory).slice(-2)).toEqual(["--diff", base]);
  expect(readFileSync(join(result.directory, "reports/scan.log"), "utf8")).toBe(
    message,
  );
});

test.each(["$(SYNTHETIC)", "prefix-$(SYNTHETIC)"])(
  "rejects %s before runtime expansion or CLI invocation",
  (base) => {
    const env = revisionEnv("diff", base);
    const result = runStep(scan, env);
    const invocation = readdirSync(result.directory).includes("arguments")
      ? argumentsFor(result.directory).slice(-2)
      : null;
    expect(invocation).toBeNull();
    expect(env.BASE_REVISION).toBe("");
    expect(result.status).toBe(2);
    expect(result.stdout).toBe("");
    expect(result.stderr).toBe(
      "Diff scans require a nonempty base revision without Azure macros.\n",
    );
    expect(readdirSync(join(result.directory, "reports"))).toEqual([]);
    expect(readdirSync(join(result.directory, "scan"))).toEqual([]);
  },
);

test("ignores the unused base revision in full mode", () => {
  const env = revisionEnv("full", "$(SYNTHETIC)");
  const result = runStep(scan, env);
  expect(result.status).toBe(0);
  expect(argumentsFor(result.directory)).not.toContain("--diff");
  expect(env.BASE_REVISION).toBe("");
});

const diagnostic = "##vso[task.setvariable variable=synthetic]unexpected\n";

for (const status of [0, 1, 2, 130]) {
  test(`keeps scan output out of the agent log and preserves exit ${status}`, () => {
    const result = runStep(scan, {
      MOCK_STDERR: diagnostic,
      MOCK_EXIT_CODE: String(status),
      FAIL_ON_SEVERITY: "high",
    });
    expect(result.status).toBe(status);
    expect(argumentsFor(result.directory).slice(-2)).toEqual([
      "--fail-on-severity",
      "high",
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
  });
}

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
    "and(succeededOrFailed(), eq(variables['sarifReady'], 'true'))",
  );
});

test("retains selected reports without copying raw state or credentials", () => {
  const collect = steps.find((step) => step.name === "stageReports")!;
  const reports = ["findings.json", "report.md", "scan-manifest.json"];
  const result = runStep(collect, {}, [
    ...reports,
    "auth.json",
    "transcript.jsonl",
    "workbench.sqlite3",
  ]);
  expect(result.status).toBe(0);
  expect(readdirSync(join(result.directory, "reports")).sort()).toEqual(
    reports,
  );
  expect(runStep(collect).status).toBe(0);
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
  for (const step of steps) {
    expect(step.env ?? {}).not.toHaveProperty("SYSTEM_ACCESSTOKEN");
  }
});
