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

const pr = {
  number: 7,
  state: "open",
  draft: false,
  base: { ref: "main", repo: { full_name: repository } },
  head: { sha: sourceSha, repo: { full_name: repository } },
};
const unexpectedLookup = () => assert.fail("unexpected PR lookup");

test("selection and approval require the same open PR revision against this repository's main branch", async () => {
  const target = await resolveScanTarget(context, () => pr);
  assert.deepEqual(target, { pr: 7, sha: sourceSha });
  for (const change of [
    { head: { ...pr.head, sha: mainSha } },
    { state: "closed" },
    { base: { ...pr.base, ref: "release" } },
    { base: { ...pr.base, repo: { full_name: "other/invoices" } } },
  ]) {
    const lookup = () => ({ ...pr, ...change });
    assert.equal(await resolveScanTarget(context, lookup), null);
    assert.equal(await resolveScanTarget({ ...context, target }, lookup), null);
  }
});

test("a manual baseline uses the trusted workflow commit", async () => {
  assert.deepEqual(
    await resolveScanTarget({ ...context, event: {} }, unexpectedLookup),
    { pr: 0, sha: mainSha },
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
    { eventName: "pull_request", event: { pull_request: pr } },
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

test("resolver CLI rechecks the approved draft fork or baseline even when event inputs change", (t) => {
  const root = mkdtempSync(join(tmpdir(), "invoice-desk-target-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const eventPath = join(root, "event.json");
  const outputPath = join(root, "output.txt");
  const fork = {
    ...pr,
    draft: true,
    head: { sha: sourceSha, repo: { full_name: "contributor/invoices" } },
  };
  const mockGh = join(root, "mock-gh.mjs");
  writeFileSync(
    mockGh,
    `
    import assert from "node:assert/strict";
    import childProcess from "node:child_process";
    import { syncBuiltinESMExports } from "node:module";
    childProcess.execFileSync = (command, args) => {
      assert.notEqual(process.env.PR_NUMBER, "0", "unexpected baseline lookup");
      assert.equal(command, "gh");
      assert.deepEqual(args, ["api", ${JSON.stringify(`repos/${repository}/pulls/7`)}]);
      return JSON.stringify(${JSON.stringify(fork)});
    };
    syncBuiltinESMExports();
  `,
  );
  const selected = `sha=${sourceSha}\npr=7\n`;
  const baseline = `sha=${mainSha}\npr=\n`;
  const changed = { inputs: { pr_number: "9", source_sha: mainSha } };
  for (const [eventName, approval, output] of [
    ["workflow_dispatch", {}, selected],
    ["workflow_dispatch", { PR_NUMBER: "7", SOURCE_SHA: sourceSha }, selected],
    [
      "workflow_dispatch",
      { PR_NUMBER: "7", SOURCE_SHA: mainSha },
      "sha=\npr=\n",
    ],
    ["workflow_dispatch", { PR_NUMBER: "0", SOURCE_SHA: sourceSha }, baseline],
    ["schedule", {}, baseline],
  ]) {
    writeFileSync(
      eventPath,
      JSON.stringify(approval.PR_NUMBER === "7" ? changed : context.event),
    );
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
