import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { resolveScanTarget } from "./invoice-desk-target.mjs";

const repository = "example/invoices";
const sourceSha = "1".repeat(40);
const mainSha = "2".repeat(40);
const context = {
  eventName: "workflow_dispatch",
  repository,
  sha: mainSha,
  event: { inputs: { pr_number: "7", source_sha: sourceSha } },
};
function pullRequest(overrides = {}) {
  return {
    number: 7,
    state: "open",
    draft: false,
    base: { ref: "main", repo: { full_name: repository } },
    head: { sha: sourceSha, repo: { full_name: repository } },
    ...overrides,
  };
}

const unexpectedLookup = () => assert.fail("unexpected PR lookup");

test("approval rechecks the originally selected PR and revision", async () => {
  const pr = pullRequest({
    draft: true,
    head: { sha: sourceSha, repo: { full_name: "contributor/invoices" } },
  });
  const lookup = (number) => {
    assert.equal(number, "7");
    return pr;
  };
  const target = await resolveScanTarget(context, lookup);
  assert.deepEqual(target, { pr: 7, sha: sourceSha });
  const approved = {
    ...context,
    target,
    event: { inputs: { pr_number: "9", source_sha: mainSha } },
  };
  assert.deepEqual(await resolveScanTarget(approved, lookup), target);
  pr.head.sha = mainSha;
  assert.equal(await resolveScanTarget(approved, lookup), null);
  assert.equal(await resolveScanTarget(context, lookup), null);
});

test("a PR must still be open against this repository's main branch", async () => {
  const pr = pullRequest();
  const target = await resolveScanTarget(context, () => pr);
  for (const change of [
    { state: "closed" },
    { base: { ...pr.base, ref: "release" } },
    { base: { ...pr.base, repo: { full_name: "other/invoices" } } },
  ]) {
    const lookup = () => ({ ...pr, ...change });
    assert.equal(await resolveScanTarget(context, lookup), null);
    assert.equal(await resolveScanTarget({ ...context, target }, lookup), null);
  }
});

test("manual and approved baselines use the trusted workflow commit", async () => {
  const target = { pr: 0, sha: mainSha };
  assert.deepEqual(
    await resolveScanTarget({ ...context, event: {} }, unexpectedLookup),
    target,
  );
  assert.deepEqual(
    await resolveScanTarget(
      { ...context, target: { pr: 0, sha: sourceSha } },
      unexpectedLookup,
    ),
    target,
  );
});

test("incomplete or invalid PR inputs fail instead of falling back to a baseline", async () => {
  for (const inputs of [
    { pr_number: "7" },
    { source_sha: sourceSha },
    { pr_number: "-1", source_sha: sourceSha },
    { pr_number: "7", source_sha: "main" },
  ]) {
    await assert.rejects(
      resolveScanTarget({ ...context, event: { inputs } }, unexpectedLookup),
      /require both/,
    );
  }
});

test("PR events and completed PR workflows do not queue inference or query GitHub", async () => {
  for (const trigger of [
    { eventName: "pull_request", event: { pull_request: pullRequest() } },
    {
      eventName: "workflow_run",
      event: {
        workflow_run: {
          event: "pull_request",
          conclusion: "success",
          head_sha: sourceSha,
          pull_requests: [{ number: 7 }],
        },
      },
    },
  ]) {
    assert.deepEqual(
      await resolveScanTarget({ ...context, ...trigger }, unexpectedLookup),
      null,
      trigger.eventName,
    );
  }
});

test("resolver CLI emits the requested target without dispatching another workflow", (t) => {
  const root = mkdtempSync(join(tmpdir(), "invoice-desk-target-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const eventPath = join(root, "event.json");
  const outputPath = join(root, "output.txt");
  const mockGh = join(root, "mock-gh.mjs");
  writeFileSync(
    mockGh,
    `
    import assert from "node:assert/strict";
    import childProcess from "node:child_process";
    import { syncBuiltinESMExports } from "node:module";
    childProcess.execFileSync = (command, args) => {
      assert.equal(command, "gh");
      assert.deepEqual(args, ["api", ${JSON.stringify(`repos/${repository}/pulls/7`)}]);
      return JSON.stringify(${JSON.stringify(pullRequest())});
    };
    syncBuiltinESMExports();
  `,
  );
  writeFileSync(eventPath, JSON.stringify(context.event));
  for (const [eventName, approval, output] of [
    ["workflow_dispatch", {}, `sha=${sourceSha}\npr=7\n`],
    [
      "workflow_dispatch",
      { PR_NUMBER: "7", SOURCE_SHA: mainSha },
      "sha=\npr=\n",
    ],
    ["schedule", {}, `sha=${mainSha}\npr=\n`],
  ]) {
    writeFileSync(outputPath, "");
    execFileSync(
      process.execPath,
      [
        "--import",
        pathToFileURL(mockGh).href,
        join(import.meta.dirname, "invoice-desk-target.mjs"),
      ],
      {
        encoding: "utf8",
        env: {
          ...approval,
          GITHUB_REPOSITORY: repository,
          GITHUB_SHA: mainSha,
          GITHUB_EVENT_NAME: eventName,
          GITHUB_EVENT_PATH: eventPath,
          GITHUB_OUTPUT: outputPath,
        },
      },
    );
    assert.equal(readFileSync(outputPath, "utf8"), output);
  }
});
