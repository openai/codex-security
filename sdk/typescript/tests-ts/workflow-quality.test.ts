import { execFileSync } from "node:child_process";
import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { git, gitFixtureEnv } from "./git-fixture.js";
import { writeSource } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  bindValues,
  expression,
  interpolate,
  workflow,
} from "./support/workflow.js";

const ci = workflow("node-ci");
const classifier = ci.jobs["classify-changes"]!;
const gate = ci.jobs["ci"]!;
const confirmation = gate.steps!.at(-1)!;
const checks = Object.entries(ci.jobs).filter(
  ([name]) => !["classify-changes", "ci", "sdk-reports"].includes(name),
);

function eventContext(action: string, changes: Record<string, unknown> = {}) {
  return {
    github: {
      workflow: "node-ci",
      event_name: action === "push" ? "push" : "pull_request",
      event: {
        action,
        changes,
        pull_request: action === "push" ? {} : { number: 1 },
      },
      run_id: 123,
    },
    always: () => true,
    fromJSON: JSON.parse,
  };
}

test.each([
  ["push", {}, true],
  ["opened", {}, true],
  ["synchronize", {}, true],
  ["reopened", {}, true],
  ["edited", { base: { ref: { from: "main" } } }, true],
  ["edited", { title: { from: "Previous title" } }, false],
  ["edited", { body: { from: "Previous body" } }, false],
  ["edited", {}, false],
] as const)(
  "routes %s / %p without replacing required source checks",
  (action, changes, sourceEvent) => {
    const context = eventContext(action, changes);
    expect(interpolate(classifier["timeout-minutes"] as string, context)).toBe(
      sourceEvent ? "10" : "40",
    );
    const proof = classifier.steps!.find(({ id }) => id === "proof")!;
    expect(expression(proof.if!, context)).toBe(action === "edited");
    expect(expression(gate.if!, context)).toBe(true);
    expect(expression(confirmation.if!, context)).toBe(action === "edited");
    const group = interpolate(ci.concurrency!.group, context);
    expect(group).toBe(
      action === "push"
        ? "node-ci-123"
        : sourceEvent
          ? "node-ci-1"
          : "node-ci-1-metadata",
    );
    expect(
      interpolate(ci.concurrency!["cancel-in-progress"] as string, context),
    ).toBe(action === "push" ? "false" : "true");
  },
);

test.each(["test", "windows-test"])(
  "%s shards require a package and skip PR source events after failed static checks",
  (shard) => {
    const sdkGate = ci.jobs[shard]!.if!;
    const needs = {
      "classify-changes": {
        outputs: { required: JSON.stringify({ [shard]: true }) },
      },
      package: { result: "success" },
      "static-checks": { result: "failure" },
    };
    const run = (action = "synchronize", cancelled = false) =>
      interpolate(sdkGate, {
        ...eventContext(action),
        needs,
        cancelled: () => cancelled,
      });
    expect(run()).toBe("false");
    expect(run("push")).toBe("true");
    expect(run("edited")).toBe("true");
    needs["static-checks"].result = "success";
    expect(run()).toBe("true");
    expect(run("synchronize", true)).toBe("false");
    needs.package.result = "failure";
    expect(run()).toBe("false");
    needs.package.result = "success";
    needs["classify-changes"].outputs.required = JSON.stringify({
      [shard]: false,
    });
    expect(run()).toBe("false");
  },
);

test("all source jobs depend on classification and titles cannot block source checks", () => {
  expect(ci.on.pull_request!.types).toEqual([
    "opened",
    "edited",
    "reopened",
    "synchronize",
  ]);
  for (const [id, job] of Object.entries(ci.jobs)) {
    if (id !== "classify-changes") {
      const dependencies = Array.isArray(job.needs) ? job.needs : [job.needs];
      expect(dependencies, id).toContain("classify-changes");
    }
  }
  expect(JSON.stringify(classifier)).not.toContain("PR_TITLE");
  expect(classifier.if).toBeUndefined();
});

test("SDK reports only follow successful PR shards and cannot block the gate", () => {
  const reports = ci.jobs["sdk-reports"]!;
  expect(reports.needs).toContain("test");
  expect(reports["continue-on-error"]).toBe(true);
  expect(gate.needs).not.toContain("sdk-reports");
  const runs = (event: string, result: string) =>
    expression(reports.if!, {
      github: { event_name: event },
      needs: { test: { result } },
    });
  expect(runs("pull_request", "success")).toBe(true);
  expect(runs("pull_request", "skipped")).toBe(false);
  expect(runs("push", "success")).toBe(false);
});

test("requires every selected source validation in the centralized gate", async () => {
  const checkout = classifier.steps!.find(({ uses }) =>
    uses?.startsWith("actions/checkout@"),
  );
  expect(checkout?.with).toMatchObject({
    "fetch-depth": 2,
    "persist-credentials": false,
  });
  expect(checkout).not.toHaveProperty("if");

  expect(new Set([gate.needs].flat())).toEqual(
    new Set(["classify-changes", ...checks.map(([name]) => name)]),
  );
  expect(ci.jobs["action-ci"]).toMatchObject({
    uses: "./.github/workflows/action-ci.yml",
    with: {
      "sdk-contracts":
        "${{ !fromJSON(needs.classify-changes.outputs.required).test }}",
    },
  });
  const sdkShards = ["test", "windows-test"];
  for (const [name, job] of checks) {
    if (sdkShards.includes(name)) expect(job.needs).toContain("static-checks");
    else
      expect(job.if ?? "", name).not.toMatch(/\b(always|failure|cancelled)\(/u);
  }

  const { selectChecks } = await import(
    new URL("../../../.github/scripts/select-ci-checks.mjs", import.meta.url)
      .href
  );
  const jobs = Object.keys(selectChecks([], { event: "push" }).required);
  expect(new Set(jobs)).toEqual(new Set(checks.map(([name]) => name)));
  const classifierOutputs = classifier.outputs!;
  const outputs = bindValues(classifierOutputs, {
    steps: {
      proof: { outputs: { "source-run": "7", "edit-attempt": "1" } },
      scope: { outputs: {} },
    },
  });
  expect(
    bindValues(confirmation.env, {
      github: {},
      needs: { "classify-changes": { outputs } },
    }),
  ).toMatchObject({ VERIFIED_SOURCE_RUN: "7", CLASSIFIER_ATTEMPT: "1" });
  expect(JSON.parse(outputs["required"]!)).toEqual({});
  for (const enabled of [undefined, ...jobs]) {
    const required = JSON.stringify(enabled ? { [enabled]: true } : {});
    const outputs = bindValues(classifierOutputs, {
      ...eventContext("synchronize"),
      steps: { proof: { outputs: {} }, scope: { outputs: { required } } },
    });
    expect(outputs["source-run"]).toBe("");
    const context = {
      ...eventContext("synchronize"),
      needs: {
        "classify-changes": { outputs },
        package: { result: "success" },
        "static-checks": { result: "success" },
      },
      cancelled: () => false,
    };
    const scheduled = checks.filter(
      ([, job]) => !job.if || expression(job.if, context),
    );
    expect(scheduled.map(([name]) => name)).toEqual(enabled ? [enabled] : []);
  }
  // Without a status function GitHub implicitly skips the gate on failed dependencies.
  expect(gate.name).toBe("ci");
  expect(gate.if).toMatch(/\balways\(\)/u);
  const result = gate.steps!.find(
    ({ run }) => run === "node .github/scripts/check-ci-results.mjs",
  )!;
  expect(result.env?.["CI_RESULTS"]).toBe("${{ toJSON(needs) }}");
  expect(result.if).toBeUndefined();
  expect(confirmation.run).toBe(
    "node .github/scripts/verify-pr-source.mjs confirm-target",
  );
  for (const required of [gate, result, confirmation])
    expect(required["continue-on-error"]).toBeFalsy();
});

test("title corrections validate independently on every target branch", () => {
  const { pull_request } = workflow("validate-pr-title").on;
  expect(pull_request).not.toHaveProperty("branches");
  expect(pull_request!.types).toEqual(ci.on.pull_request!.types);
});

test("a verified edit skips selection and passes its source and attempt to the required gate", () => {
  const scope = classifier.steps!.find(({ id }) => id === "scope")!;
  for (const source of ["", "123"]) {
    const proof = { outputs: { "source-run": source, "edit-attempt": "2" } };
    const steps = { proof, scope: { outputs: {} } };
    expect(expression(scope.if!, { steps })).toBe(!source);
    const outputs = bindValues(classifier.outputs, { steps });
    expect(outputs["required"]).toBe("{}");
    const needs = { "classify-changes": { outputs } };
    expect(bindValues(confirmation.env, { github: {}, needs })).toMatchObject({
      VERIFIED_SOURCE_RUN: source,
      CLASSIFIER_ATTEMPT: "2",
    });
  }
});

test("classification uses both sides of a merge rename and all checks for retargets", async () => {
  const scope = classifier.steps!.find(
    (step) => step.name === "Select required checks",
  )!;
  const [command, script] = scope.run!.split(" ");
  expect(command).toBe("node");
  await using fixture = await scopedTemporaryDirectory("ci-merge-diff-");
  const repository = join(fixture.path, "repository");
  const guide = "sdk/typescript/docs/hosted-scans.md";
  writeSource(repository, guide, "Packaged guide\n");
  git(repository, "init", "-b", "main");
  git(repository, "config", "commit.gpgsign", "false");
  git(repository, "add", ".");
  git(repository, "commit", "-m", "Initial fixture");
  git(repository, "checkout", "-qb", "docs");
  await mkdir(join(repository, "github-action"));
  git(repository, "config", "diff.renames", "true");
  git(repository, "mv", guide, "github-action/README.md");
  git(repository, "commit", "-m", "Rename packaged guide");
  git(repository, "checkout", "-q", "main");
  writeSource(repository, "runtime.ts", "export const value = 1;\n");
  git(repository, "add", ".");
  git(repository, "commit", "-m", "Independent base change");
  git(repository, "merge", "--no-ff", "docs", "-m", "Merge fixture");
  for (const context of [
    eventContext("synchronize"),
    eventContext("edited", { base: { ref: { from: "previous" } } }),
  ]) {
    const { action } = context.github.event;
    const output = join(fixture.path, action);
    execFileSync(
      command!,
      [fileURLToPath(new URL(`../../../${script}`, import.meta.url))],
      {
        cwd: repository,
        env: {
          ...gitFixtureEnv(),
          ...bindValues(scope.env, context),
          GITHUB_OUTPUT: output,
        },
      },
    );
    const required = /^required=(.+)$/m.exec(await readFile(output, "utf8"))!;
    expect(JSON.parse(required[1]!)).toEqual(
      Object.fromEntries(
        checks.map(([name]) => [
          name,
          action === "edited" ||
            ["static-checks", "package", "compatibility", "action-ci"].includes(
              name,
            ),
        ]),
      ),
    );
  }
});
