import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import {
  bindValues,
  stepEnabled,
  parseWorkflow,
  expression,
  interpolate,
  type WorkflowStep,
} from "./support/workflow.js";
import {
  argumentsFor,
  runCliInstallation,
  runWorkflowScript,
} from "./support/workflow-script.js";

const workflow = parseWorkflow(
  readFileSync(
    new URL(
      "../../../examples/github-actions/codex-security.yml",
      import.meta.url,
    ),
    "utf8",
  ),
);
const job = workflow.jobs["scan"]!;
const steps = job.steps!;
const scan = steps.find((step) => step.id === "scan")!;
const sarif = steps.find((step) => step.id === "sarif")!;
const temporaryDirectories = createTemporaryDirectoriesSync();

afterEach(temporaryDirectories.cleanup);

test("example sets up Python only for a legacy CLI", () => {
  const install = steps.find((step) => step.id === "install")!;
  const setup = steps.find((step) =>
    step.uses?.startsWith("actions/setup-python@"),
  )!;
  expect(steps.indexOf(setup)).toBeGreaterThan(steps.indexOf(install));
  for (const legacy of [false, true]) {
    const result = runCliInstallation(
      temporaryDirectories.create("workflow install "),
      install.run!,
      legacy,
    );
    expect(result.status, result.stderr).toBe(0);
    expect(stepEnabled(setup, { install: result })).toBe(legacy);
  }
});

function runStep(step: WorkflowStep, overrides: Record<string, string> = {}) {
  const directory = temporaryDirectories.create("codex actions example ");
  // Git Bash accepts forward-slash drive paths on Windows.
  const root = directory.replaceAll("\\", "/");
  const result = runWorkflowScript(directory, step.run, {
    RUNNER_TEMP: root,
    ARGUMENTS_PATH: `${root}/arguments`,
    GITHUB_WORKSPACE: `${root}/repository with spaces`,
    GITHUB_OUTPUT: `${root}/outputs`,
    EVENT_NAME: "workflow_dispatch",
    BASE_SHA: "",
    FAIL_ON_SEVERITY: "",
    ...overrides,
  });
  return { ...result, directory, root, args: argumentsFor(directory) };
}

test("scans PR changes at the default merge checkout with literal arguments", () => {
  const base = "a".repeat(40);
  const result = runStep(scan, {
    EVENT_NAME: "pull_request",
    BASE_SHA: base,
  });
  expect(result.status).toBe(0);
  expect(result.args.slice(0, 2)).toEqual([
    "scan",
    `${result.root}/repository with spaces`,
  ]);
  expect(result.args.slice(-2)).toEqual(["--diff", base]);
  const checkout = steps.find((step) =>
    step.uses?.startsWith("actions/checkout@"),
  )!;
  expect(checkout.with?.["fetch-depth"]).toBe(0);
  expect(checkout.with?.["persist-credentials"]).toBe(false);
  expect(checkout.with?.["ref"]).toBeUndefined();
});

test("manual scans have no default severity or diff gate", () => {
  const result = runStep(scan);
  expect(result.status).toBe(0);
  expect(result.args[0]).toBe("scan");
  expect(result.args).not.toContain("--diff");
  expect(result.args).not.toContain("--fail-on-severity");
  expect(job.env!["FAIL_ON_SEVERITY"]).toBe("");
});

for (const status of [1, 2]) {
  test(`preserves scan exit ${status} and writes its result for later steps`, () => {
    const result = runStep(scan, {
      MOCK_EXIT_CODE: String(status),
      FAIL_ON_SEVERITY: "high",
    });
    expect(result.status).toBe(status);
    expect(result.args.slice(-2)).toEqual(["--fail-on-severity", "high"]);
    expect(readFileSync(join(result.directory, "outputs"), "utf8")).toBe(
      `exit-code=${status}\n`,
    );
    expect(
      JSON.parse(
        readFileSync(
          join(result.directory, "codex-security-result.json"),
          "utf8",
        ),
      ),
    ).toEqual({ mock: true });
  });
}

test("exports the completed scan with source-root fingerprints outside the checkout", () => {
  const result = runStep(sarif);
  expect(result.status).toBe(0);
  expect(result.args).toEqual([
    "export",
    `${result.root}/codex-security-scan`,
    "--export-format",
    "sarif",
    "--source-root",
    `${result.root}/repository with spaces`,
    "--output",
    `${result.root}/codex-security.sarif`,
  ]);
});

test("SARIF export accepts completed policy violations and upload requires successful export", () => {
  const upload = steps.find((step) =>
    step.uses?.startsWith("github/codeql-action/upload-sarif@"),
  )!;
  const result = (code: string) => ({
    scan: { outputs: { "exit-code": code } },
  });
  expect(stepEnabled(sarif, result("0"))).toBe(true);
  expect(stepEnabled(sarif, result("1"))).toBe(true);
  expect(stepEnabled(sarif, result("2"))).toBe(false);
  expect(stepEnabled(sarif, result("1"), true)).toBe(false);
  const success = { sarif: { outcome: "success" } };
  expect(stepEnabled(upload, success)).toBe(true);
  expect(stepEnabled(upload, success, true)).toBe(false);
  expect(stepEnabled(upload, { sarif: { outcome: "failure" } })).toBe(false);
});

test("the credentialed job excludes fork, draft, and Dependabot pull requests", () => {
  expect(workflow.on).toHaveProperty("pull_request");
  expect(workflow.on).not.toHaveProperty("pull_request_target");
  const repository = "owner/repo";
  const admitted = (full_name: string, actor = "author", draft = false) =>
    expression(job.if!, {
      github: {
        event_name: "pull_request",
        repository,
        actor,
        event: { pull_request: { draft, head: { repo: { full_name } } } },
      },
    });
  expect(admitted(repository)).toBe(true);
  expect(admitted("fork/repo")).toBe(false);
  expect(admitted(repository, "dependabot[bot]")).toBe(false);
  expect(admitted(repository, "author", true)).toBe(false);

  const aws = steps.find((step) => step.id === "aws")!;
  expect(aws.with?.["output-env-credentials"]).toBe(false);
  expect(aws.with?.["output-credentials"]).toBe(true);
  expect(scan.env).toHaveProperty("AWS_SESSION_TOKEN");
  for (const step of steps) {
    expect(step.env ?? {}).not.toHaveProperty("GH_TOKEN");
    expect(step.env ?? {}).not.toHaveProperty("GITHUB_TOKEN");
    if (step.uses) expect(step.uses).toMatch(/@[a-f0-9]{40}$/);
  }
});

test("the required completion check runs even if the scan is skipped and passes only on success", () => {
  const completion = workflow.jobs["scan-completion"]!;
  const name = (event_name: string) =>
    interpolate(completion.name!, { github: { event_name } });
  expect(name("pull_request")).toBe("Codex Security scan completion");
  for (const event of ["workflow_dispatch", "schedule"])
    expect(name(event)).toBe("Codex Security full scan completion");
  expect(completion["timeout-minutes"]).toBe(5);
  expect(completion.needs).toBe("scan");
  expect(completion.if).toBe("always()");
  expect(completion.permissions).toEqual({});
  expect(completion.secrets).toBeUndefined();
  expect(completion["continue-on-error"]).toBeFalsy();
  expect(completion.steps).toHaveLength(1);
  const check = completion.steps![0]!;
  expect(check.uses).toBeUndefined();
  expect(check.if).toBeUndefined();
  expect(check["continue-on-error"]).toBeFalsy();

  const directory = temporaryDirectories.create("scan completion ");
  for (const code of ["", "0", "1", "2"]) {
    const outputs = bindValues(job.outputs, {
      steps: { scan: { outputs: { "exit-code": code } } },
    });
    for (const result of ["skipped", "failure", "cancelled", "success"]) {
      const env = bindValues(check.env, {
        needs: { scan: { result, outputs } },
      });
      const { status, stdout } = runWorkflowScript(directory, check.run, env);
      expect(status, stdout).toBe(result === "success" && code === "0" ? 0 : 1);
      if (!code) expect(stdout).toContain("missing");
    }
  }
});
