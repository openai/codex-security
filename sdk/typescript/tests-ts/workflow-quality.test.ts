import { execFileSync, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { workflow } from "./support/workflow.js";

const ci = workflow("node-ci");

// These workflow expressions use boolean/string operators shared with JavaScript.
// Evaluate the YAML itself so routing and check-name regressions are exercised.
function expression(source: string, context: Record<string, unknown>): unknown {
  return new Function(...Object.keys(context), `return (${source});`)(
    ...Object.values(context),
  );
}

function interpolate(source: string, context: Record<string, unknown>): string {
  return source.replace(/\$\{\{(.*?)\}\}/g, (_, value: string) =>
    String(expression(value, context)),
  );
}

function eventContext(
  action: string,
  changes: Record<string, unknown> = {},
  title = "test(ci): update checks",
) {
  return {
    github: {
      workflow: "node-ci",
      event_name: action === "push" ? "push" : "pull_request",
      event: {
        action,
        changes,
        pull_request: action === "push" ? {} : { number: 1, title },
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
    const classifier = ci.jobs["classify-changes"]!;
    expect(classifier.if).toBeUndefined();
    const proof = classifier.steps!.find(
      ({ name }) => name === "Verify pull request source",
    )!;
    expect(expression(proof.if!, context)).toBe(!sourceEvent);
    const gate = ci.jobs["ci"]!;
    expect(gate.name).toBe("ci");
    expect(expression(gate.if!, context)).toBe(true);
    const confirmation = gate.steps!.at(-1)!;
    expect(confirmation.run).toBe(
      "node .github/scripts/verify-pr-source.mjs confirm-target",
    );
    expect(expression(confirmation.if!, context)).toBe(!sourceEvent);
    const sourceGroup = interpolate(
      ci.concurrency!.group,
      eventContext("synchronize"),
    );
    const group = interpolate(ci.concurrency!.group, context);
    expect(group === sourceGroup).toBe(sourceEvent && action !== "push");
    expect(
      interpolate(ci.concurrency!["cancel-in-progress"] as string, context),
    ).toBe(action === "push" ? "false" : "true");
    for (const name of ["test", "windows-test"]) {
      const sdkShards = { test: true, "windows-test": true };
      const outputs = { required: JSON.stringify(sdkShards) };
      const needs = {
        "classify-changes": { outputs },
        package: { result: "success" },
        "static-checks": { result: "failure" },
      };
      const run = (cancelled = false) =>
        interpolate(ci.jobs[name]!.if!, {
          ...context,
          needs,
          cancelled: () => cancelled,
        });
      expect(run()).toBe(String(action === "push" || action === "edited"));
      needs["static-checks"].result = "success";
      expect(run()).toBe("true");
      expect(run(true)).toBe("false");
      needs.package.result = "failure";
      expect(run()).toBe("false");
      needs.package.result = "success";
      outputs.required = JSON.stringify({ ...sdkShards, [name]: false });
      expect(run()).toBe("false");
    }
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
  const classifier = ci.jobs["classify-changes"]!;
  expect(JSON.stringify(classifier)).not.toContain("PR_TITLE");
  expect(classifier.if).toBeUndefined();
});

// These scripts run in Ubuntu Bash in CI, independent of the CLI platform.
const bashTest = test.skipIf(process.platform === "win32");

bashTest(
  "title corrections validate independently on every target branch",
  async () => {
    const titleWorkflow = workflow("validate-pr-title");
    expect(titleWorkflow.on.pull_request).not.toHaveProperty("branches");
    expect(titleWorkflow.on.pull_request!.types).toEqual(
      ci.on.pull_request!.types,
    );
    const step = titleWorkflow.jobs["validate-pr-title"]!.steps!.find(
      (candidate) => candidate.name === "Check conventional title",
    )!;
    for (const [title, expected] of [
      ["Invalid title", 1],
      ["test(ci): valid title", 0],
      ["test(ci): valid title\nInvalid continuation", 1],
      ["test(ci): corrected title", 0],
    ] as const) {
      const result = spawnSync("bash", ["-c", step.run!], {
        encoding: "utf8",
        env: { ...process.env, PR_TITLE: title },
      });
      expect(result.status, result.stderr).toBe(expected);
    }
  },
);

test("classification uses the PR merge diff and validates retargeted merge parents", async () => {
  const scope = ci.jobs["classify-changes"]!.steps!.find(
    (step) => step.name === "Select required checks",
  )!;
  const [command, script] = scope.run!.split(" ");
  expect(command).toBe("node");
  const directory = await mkdtemp(join(tmpdir(), "ci-merge-diff-"));
  const repository = join(directory, "repository");
  const output = join(directory, "outputs");
  await mkdir(repository);
  const git = (...args: string[]) =>
    execFileSync(
      "git",
      [
        "-c",
        "user.name=CI Test",
        "-c",
        "user.email=ci@example.invalid",
        "-c",
        "commit.gpgsign=false",
        ...args,
      ],
      { cwd: repository, encoding: "utf8", stdio: "pipe" },
    );
  try {
    git("init", "-b", "main");
    await writeFile(join(repository, "README.md"), "Original documentation\n");
    git("add", ".");
    git("commit", "-m", "Initial fixture");
    git("checkout", "-b", "docs");
    await writeFile(join(repository, "README.md"), "Updated documentation\n");
    git("commit", "-am", "Update documentation");
    git("checkout", "main");
    await writeFile(
      join(repository, "runtime.ts"),
      "export const value = 1;\n",
    );
    git("add", ".");
    git("commit", "-m", "Independent base change");
    git("merge", "--no-ff", "docs", "-m", "Merge fixture");
    const classify = (env: Record<string, string> = {}) =>
      spawnSync(
        command!,
        [fileURLToPath(new URL(`../../../${script}`, import.meta.url))],
        {
          cwd: repository,
          encoding: "utf8",
          env: {
            ...process.env,
            EVENT_NAME: "pull_request",
            GITHUB_SHA: git("rev-parse", "HEAD").trim(),
            BASE_CHANGED: "false",
            GITHUB_OUTPUT: output,
            ...env,
          },
        },
      );
    const result = classify();
    expect(result.status, result.stderr).toBe(0);
    const required = (data: string) => {
      const outputs = Object.fromEntries(
        data
          .trim()
          .split("\n")
          .map((line) => line.split("=")),
      );
      return JSON.parse(outputs["required"]!);
    };
    expect(required(await readFile(output, "utf8"))).toMatchObject({
      test: false,
      "workflow-quality": false,
    });

    const base = git("rev-parse", "HEAD^1").trim();
    const head = git("rev-parse", "docs").trim();
    const old = git("rev-parse", "HEAD^1^1").trim();
    const eventPath = join(directory, "event.json");
    const baseEdit = { base: { ref: { from: "previous" } } };
    for (const [changes, expectedBase, expectedHead, valid] of [
      [baseEdit, base, head, true],
      [baseEdit, old, head, false],
      [baseEdit, base, old, false],
      [{ title: { from: "Previous title" } }, old, head, true],
    ] as const) {
      await writeFile(
        eventPath,
        JSON.stringify({
          changes,
          pull_request: {
            base: { ref: "main", sha: expectedBase },
            head: { sha: expectedHead },
          },
        }),
      );
      await writeFile(output, "");
      const retarget = classify({
        BASE_CHANGED: "true",
        GITHUB_EVENT_PATH: eventPath,
      });
      expect(retarget.status, retarget.stderr).toBe(valid ? 0 : 1);
      const selection = await readFile(output, "utf8");
      if (valid) expect(required(selection)["workflow-quality"]).toBe(true);
      else {
        expect(retarget.stderr).toContain(base);
        expect(retarget.stderr).toContain(head);
        expect(retarget.stderr).toContain("Stale test merge");
        expect(selection).toBe("");
      }
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
