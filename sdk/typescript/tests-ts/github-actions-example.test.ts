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
    ...overrides,
  });
  return { ...result, directory, root, args: argumentsFor(directory) };
}

test.each([
  ["workflow_dispatch", "", 0],
  ["pull_request", "", 0],
  ["pull_request", "high", 1],
  ["workflow_dispatch", "critical", 2],
] as const)(
  "%s forwards the %p threshold and records scan exit %p",
  (event, threshold, status) => {
    const base = event === "pull_request" ? "a".repeat(40) : "";
    const env = bindValues(
      { ...job.env, FAIL_ON_SEVERITY: threshold, ...scan.env },
      {
        github: {
          event_name: event,
          sha: "b".repeat(40),
          event: { pull_request: { base: { sha: base } } },
        },
        steps: {
          aws: {
            outputs: {
              "aws-access-key-id": "fixture-id",
              "aws-secret-access-key": "fixture-key",
              "aws-session-token": "fixture-token",
            },
          },
        },
        vars: { BEDROCK_MODEL_ID: "workflow.model" },
      },
    );
    expect(env).toMatchObject({
      AWS_ACCESS_KEY_ID: "fixture-id",
      AWS_SECRET_ACCESS_KEY: "fixture-key",
      AWS_SESSION_TOKEN: "fixture-token",
    });
    const result = runStep(scan, { ...env, MOCK_EXIT_CODE: String(status) });
    expect(result.status).toBe(status);
    expect(result.args).toEqual([
      "scan",
      `${result.root}/repository with spaces`,
      "--provider",
      "amazon-bedrock",
      "--model",
      "workflow.model",
      "--mode",
      "standard",
      "--effort",
      "high",
      "--codex",
      'responses_api_metadata.codex_security_integration="github_actions_workflow"',
      "--output-dir",
      `${result.root}/codex-security-scan`,
      "--json",
      ...(event === "pull_request" ? ["--diff", base] : []),
      ...(threshold ? ["--fail-on-severity", threshold] : []),
    ]);
    expect(readFileSync(join(result.directory, "outputs"), "utf8")).toBe(
      `exit-code=${status}\n`,
    );
    const output = join(result.directory, "codex-security-result.json");
    expect(JSON.parse(readFileSync(output, "utf8"))).toEqual({ mock: true });
  },
);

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

test("the credentialed job preserves the severity gate and rejects fork, draft, and Dependabot PRs", () => {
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

  const checkout = steps.find((step) =>
    step.uses?.startsWith("actions/checkout@"),
  )!;
  expect(checkout.with?.["fetch-depth"]).toBe(0);
  expect(checkout.with?.["persist-credentials"]).toBe(false);
  expect(checkout.with?.["ref"]).toBeUndefined();
  expect(job.env!["FAIL_ON_SEVERITY"]).toBe("");
  expect(job["continue-on-error"] ?? false).toBe(false);
  expect(scan["continue-on-error"] ?? false).toBe(false);

  const aws = steps.find((step) => step.id === "aws")!;
  expect(aws.with?.["output-env-credentials"]).toBe(false);
  expect(aws.with?.["output-credentials"]).toBe(true);
  for (const scope of [workflow, job, ...steps]) {
    const env = scope.env ?? {};
    expect(env).not.toHaveProperty("GH_TOKEN");
    expect(env).not.toHaveProperty("GITHUB_TOKEN");
    if (scope !== scan) {
      expect(env).not.toHaveProperty("AWS_ACCESS_KEY_ID");
      expect(env).not.toHaveProperty("AWS_SECRET_ACCESS_KEY");
      expect(env).not.toHaveProperty("AWS_SESSION_TOKEN");
    }
  }
  for (const step of steps) {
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
