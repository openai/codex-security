import { execFileSync, spawnSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runWorkflowScript } from "./support/workflow-script.js";
import { expression, interpolate, workflow } from "./support/workflow.js";

const ci = workflow("node-ci");

test("cache cleanup only deletes the merge ref of a PR merged at the pushed main commit", () => {
  const cleanup = workflow("clean-merged-pr-caches");
  expect(cleanup.on).toEqual({ push: { branches: ["main"] } });
  const repo = { full_name: "example/project" };
  const merged = {
    number: 42,
    base: { repo, ref: "main" },
    merged_at: "2026-01-01T00:00:00Z",
    merge_commit_sha: "a".repeat(40),
  };
  const result = runWorkflowScript(
    process.cwd(),
    `gh() {
      if [[ $1 == api ]]; then echo "$PULLS"; else echo "$*"; fi
    }
    ${process.platform === "win32" ? 'jq() { command jq --binary "$@"; }' : ""}
    ${cleanup.jobs["clean"]!.steps![0]!.run}`,
    {
      GITHUB_REPOSITORY: repo.full_name,
      GITHUB_SHA: merged.merge_commit_sha,
      PULLS: JSON.stringify([
        { ...merged, number: 1, merged_at: null },
        { ...merged, number: 2, merge_commit_sha: "b".repeat(40) },
        { ...merged, number: 3, base: { repo, ref: "other" } },
        {
          ...merged,
          number: 4,
          base: { repo: { full_name: "other/project" }, ref: "main" },
        },
        merged,
      ]),
    },
    ["-e", "-o", "pipefail"],
  );
  expect(result.status, result.stderr).toBe(0);
  expect(result.stdout.trim()).toBe(
    "cache delete --all --ref refs/pull/42/merge --succeed-on-no-caches --repo example/project",
  );
});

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
    const classifier = ci.jobs["classify-changes"]!;
    expect(interpolate(classifier["timeout-minutes"] as string, context)).toBe(
      sourceEvent ? "10" : "40",
    );
    const proof = classifier.steps!.find(
      ({ name }) => name === "Verify pull request source",
    )!;
    expect(expression(proof.if!, context)).toBe(action === "edited");
    const gate = ci.jobs["ci"]!;
    expect(gate.name).toBe("ci");
    expect(expression(gate.if!, context)).toBe(true);
    const confirmation = gate.steps!.at(-1)!;
    expect(confirmation.run).toBe(
      "node .github/scripts/verify-pr-source.mjs confirm-target",
    );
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
  const classifier = ci.jobs["classify-changes"]!;
  expect(JSON.stringify(classifier)).not.toContain("PR_TITLE");
  expect(classifier.if).toBeUndefined();
});

test("requires every selected source validation in the centralized gate", async () => {
  const classifier = ci.jobs["classify-changes"]!;
  const checkout = classifier.steps!.find(
    ({ name }) => name === "Checkout repository for change classification",
  );
  expect(checkout?.with).toMatchObject({
    "fetch-depth": 2,
    "persist-credentials": false,
  });
  expect(checkout).not.toHaveProperty("if");

  const gate = ci.jobs["ci"]!;
  const checks = Object.entries(ci.jobs).filter(
    ([name]) => name !== "classify-changes" && name !== "ci",
  );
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
  expect(classifierOutputs["source-run"]).toBe(
    "${{ steps.proof.outputs.source-run }}",
  );
  expect(classifierOutputs["required"]).toBe(
    "${{ steps.scope.outputs.required || '{}' }}",
  );
  for (const enabled of [undefined, ...jobs]) {
    const outputs = {
      required: JSON.stringify(enabled ? { [enabled]: true } : {}),
    };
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

test("classification uses the merge diff for source changes and all checks for retargets", async () => {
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
  expect(JSON.parse(outputs["required"]!)).toMatchObject({
    test: false,
    "workflow-quality": false,
  });

  await writeFile(output, "");
  const retarget = classify({ BASE_CHANGED: "true" });
  expect(retarget.status, retarget.stderr).toBe(0);
  expect(await readFile(output, "utf8")).toContain('"workflow-quality":true');
});
