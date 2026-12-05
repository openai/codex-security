import { execFileSync, spawnSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { expression, interpolate, workflow } from "./support/workflow.js";

const ci = workflow("node-ci");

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
    expect(interpolate(classifier["timeout-minutes"] as string, context)).toBe(
      sourceEvent ? "10" : "40",
    );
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

test("SDK shards require a package and skip PR source events after failed static checks", () => {
  const sdkGate = ci.jobs["test"]!.if!;
  expect(ci.jobs["windows-test"]!.if).toBe(sdkGate);
  const needs = {
    "classify-changes": { outputs: { "source-required": "true" } },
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
  needs["classify-changes"].outputs["source-required"] = "false";
  expect(run()).toBe("false");
});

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

test("requires every selected source validation in the centralized gate", async () => {
  const workflow = ci;

  const classifier = workflow.jobs["classify-changes"]!;
  const checkout = classifier.steps!.find(
    ({ name }) => name === "Checkout repository for change classification",
  );
  expect(checkout?.with).toMatchObject({
    "fetch-depth": 2,
    "persist-credentials": false,
  });
  expect(checkout).not.toHaveProperty("if");

  expect(workflow.jobs["static-checks"]?.if).toBe(
    "needs.classify-changes.outputs.source-run == ''",
  );
  const gate = workflow.jobs["ci"]!;
  const checks = Object.entries(workflow.jobs).filter(
    ([name]) => name !== "classify-changes" && name !== "ci",
  );
  expect(new Set([gate.needs].flat())).toEqual(
    new Set(["classify-changes", ...checks.map(([name]) => name)]),
  );
  expect(workflow.jobs["action-ci"]).toMatchObject({
    uses: "./.github/workflows/action-ci.yml",
    with: {
      "sdk-contracts":
        "${{ needs.classify-changes.outputs.source-required == 'false' }}",
    },
  });
  const sdkShards = ["test", "windows-test"];
  for (const [name, job] of checks) {
    if (sdkShards.includes(name)) expect(job.needs).toContain("static-checks");
    else
      expect(job.if ?? "", name).not.toMatch(/\b(always|failure|cancelled)\(/u);
  }

  // With no job results, the gate must report exactly the jobs enabled in YAML.
  const { failedChecks } = (await import(
    new URL("../../../.github/scripts/check-ci-results.mjs", import.meta.url)
      .href
  )) as { failedChecks(needs: unknown): string[] };
  const classifierOutputs = classifier.outputs!;
  expect(classifierOutputs["source-run"]).toBe(
    "${{ steps.proof.outputs.source-run }}",
  );
  const flags = Object.keys(classifierOutputs).filter(
    (key) =>
      !["source-run", "edit-attempt"].includes(key) && !key.endsWith("-matrix"),
  );
  for (const enabled of flags) {
    expect(classifierOutputs[enabled]).toBe(
      `\${{ steps.scope.outputs.${enabled} }}`,
    );
    const outputs = Object.fromEntries(
      flags.map((key) => [key, String(key === enabled)]),
    );
    const context = {
      ...eventContext("synchronize"),
      needs: {
        "classify-changes": { outputs: { ...outputs, "source-run": "" } },
        package: { result: "success" },
        "static-checks": { result: "success" },
      },
      cancelled: () => false,
    };
    const scheduled = checks.filter(
      ([, job]) => !job.if || expression(job.if, context),
    );
    expect(
      new Set(
        failedChecks({ "classify-changes": { result: "success", outputs } }),
      ),
      enabled,
    ).toEqual(new Set(scheduled.map(([name]) => name)));
  }
  expect(
    gate.steps!.find(({ name }) => name === "Require selected checks"),
  ).toMatchObject({
    run: "node .github/scripts/check-ci-results.mjs",
    env: { CI_RESULTS: "${{ toJSON(needs) }}" },
  });
});

test("title corrections validate independently on every target branch", () => {
  const { pull_request } = workflow("validate-pr-title").on;
  expect(pull_request).not.toHaveProperty("branches");
  expect(pull_request!.types).toEqual(ci.on.pull_request!.types);
});

test("classification uses the PR merge diff and validates retargeted merge parents", async () => {
  const scope = ci.jobs["classify-changes"]!.steps!.find(
    (step) => step.name === "Select required checks",
  )!;
  const [command, script] = scope.run!.split(" ");
  expect(command).toBe("node");
  await using fixture = await scopedTemporaryDirectory("ci-merge-diff-");
  const directory = fixture.path;
  const repository = join(directory, "repository");
  const output = join(directory, "outputs");
  await mkdir(repository);
  const git = (...args: string[]) =>
    execFileSync("git", args, {
      cwd: repository,
      encoding: "utf8",
      stdio: "pipe",
    }).trim();
  git("init", "-b", "main");
  git("config", "user.name", "CI Test");
  git("config", "user.email", "ci@example.invalid");
  git("config", "commit.gpgsign", "false");
  await writeFile(join(repository, "README.md"), "Original documentation\n");
  git("add", ".");
  git("commit", "-m", "Initial fixture");
  git("checkout", "-b", "docs");
  await writeFile(join(repository, "README.md"), "Updated documentation\n");
  git("commit", "-am", "Update documentation");
  git("checkout", "main");
  await writeFile(join(repository, "runtime.ts"), "export const value = 1;\n");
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
          GITHUB_SHA: git("rev-parse", "HEAD"),
          BASE_CHANGED: "false",
          GITHUB_OUTPUT: output,
          ...env,
        },
      },
    );
  const result = classify();
  expect(result.status, result.stderr).toBe(0);
  const outputs = Object.fromEntries(
    (await readFile(output, "utf8"))
      .trim()
      .split("\n")
      .map((line) => line.split("=")),
  );
  expect(outputs["source-required"]).toBe("false");
  expect(outputs["workflow-quality"]).toBe("false");

  const base = git("rev-parse", "HEAD^1");
  const head = git("rev-parse", "docs");
  const old = git("rev-parse", "HEAD^1^1");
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
    if (valid) expect(selection).toContain("workflow-quality=true");
    else {
      expect(retarget.stderr).toContain(base);
      expect(retarget.stderr).toContain(head);
      expect(retarget.stderr).toContain("Stale test merge");
      expect(selection).toBe("");
    }
  }
});
