import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, before, after } from "node:test";
import { pathToFileURL } from "node:url";
import { checkoutBase, confirmEdit, verifyEdit } from "./verify-pr-source.mjs";

let root, checkout, pr, target, sha;
before(() => {
  root = mkdtempSync(join(tmpdir(), "ci-source-"));
  checkout = join(root, "shallow");
  const git = (...args) =>
    execFileSync("git", args, {
      cwd: root,
      encoding: "utf8",
      input: "",
    }).trim();
  git("init", "--quiet", "-b", "main");
  git("config", "user.name", "CI Fixture");
  git("config", "user.email", "ci@example.test");
  const tree = git("mktree");
  const base = git("commit-tree", tree, "-m", "base");
  const head = git("commit-tree", tree, "-m", "head");
  sha = git("commit-tree", tree, "-m", "merge", "-p", base, "-p", head);
  git("update-ref", "refs/heads/main", sha);
  git("clone", "--quiet", "--depth=1", pathToFileURL(root).href, checkout);
  assert.equal(
    git("-C", checkout, "rev-parse", "--is-shallow-repository"),
    "true",
  );
  pr = {
    number: 42,
    base: { ref: "main", sha: base, repo: { id: 1 } },
    head: { ref: "feature", sha: head, repo: { id: 2 } },
  };
  target = { ...pr, merge_commit_sha: sha };
});
after(() => {
  if (root) rmSync(root, { recursive: true, force: true });
});

const passed = { status: "completed", conclusion: "success" };
const selected = { name: "Select required checks", ...passed };
const ci = { name: "ci", ...passed, run_id: 2, run_attempt: 1, steps: [] };
const classify = { ...ci, name: "classify changes", steps: [selected] };
const page = (jobs) => ({ jobs, total_count: jobs.length });
function source({ id = 2, ...changes } = {}) {
  return {
    id,
    run_number: 5,
    run_attempt: 1,
    html_url: `https://example.test/runs/${id}`,
    event: "pull_request",
    head_sha: pr.head.sha,
    pull_requests: [pr],
    referenced_workflows: [{ ref: "refs/pull/42/merge", sha }],
    display_title: "Source CI · PR #42 → main",
    ...passed,
    ...changes,
  };
}
function edit(id, conclusion = "success") {
  return source({
    id,
    run_number: id + 10,
    display_title: "PR edit CI · PR #42 → main",
    conclusion,
  });
}
function routes(history, options = {}) {
  const { id = 2, jobs, targets = [target], comparisons = [] } = options;
  const selectedJobs = [ci, classify].map((job) => ({ ...job, run_id: id }));
  const current = { ...edit(99), run_attempt: options.reportedAttempt ?? 1 };
  const runs = `actions/workflows/node-ci.yml/runs?event=pull_request&head_sha=${pr.head.sha}&per_page=100`;
  const compare = `compare/refs%2Fheads%2Fmain...${pr.base.sha}?per_page=1`;
  return {
    "pulls/42": targets,
    [`actions/runs/${id}/jobs?filter=latest&per_page=100`]: [
      jobs ?? page(selectedJobs),
    ],
    [compare]: comparisons,
    [runs]: history.map((rows) =>
      Array.isArray(rows)
        ? { workflow_runs: [current, ...rows], total_count: rows.length + 1 }
        : rows,
    ),
  };
}
function fixture(history, options = {}) {
  const pages = routes(history, options);
  function api(path) {
    const replies = pages[path];
    if (!replies?.length) throw new Error("Unexpected path: " + path);
    const result = replies.length > 1 ? replies.shift() : replies[0];
    if (result instanceof Error) throw result;
    return result;
  }
  const { base = pr.base.sha, attempt = 1, wait = false } = options;
  const input = { pr, sha, base, runId: 99, runAttempt: attempt, api };
  return {
    check: () => verifyEdit(input, () => wait),
    finish: (id, classified = attempt) => confirmEdit(input, id, classified),
  };
}

test("a unique source, its edits and the current attempt must come from a complete history of this merge", async () => {
  const initial = source();
  const run = (rows) => fixture([rows]).check();
  for (const patch of [
    { event: "workflow_dispatch" },
    { head_sha: sha },
    { pull_requests: [] },
    { display_title: "Source CI · PR #42 → other" },
    { pull_requests: [{ ...pr, base: { ...pr.base, sha: "old" } }] },
    { pull_requests: [{ ...pr, head: { ...pr.head, repo: { id: 9 } } }] },
    { referenced_workflows: [] },
    { referenced_workflows: [{ ref: "refs/pull/3/merge", sha }] },
    {
      referenced_workflows: [
        ...initial.referenced_workflows,
        { ref: "refs/pull/42/merge", sha: "old" },
      ],
    },
    { run_attempt: 2 },
    { conclusion: "cancelled" },
  ])
    assert.equal(await run([source(patch)]), "full", JSON.stringify(patch));
  for (const rows of [
    [],
    [edit(8)],
    [source({ id: 3, run_number: 6 }), initial],
    [initial, edit(5, "failure"), edit(8)],
    [initial, edit(5, "cancelled"), edit(8)],
    { total_count: 1, workflow_runs: [initial] },
    { total_count: 3, workflow_runs: [initial, edit(99)] },
    {
      total_count: 2,
      workflow_runs: [initial, { ...edit(99), run_attempt: 2 }],
    },
  ])
    assert.equal(await run(rows), "full", JSON.stringify(rows));
});

test("both gate and classifier jobs must succeed in the first source attempt with genuine selection", async () => {
  for (const jobs of [
    { ...page([ci, classify]), total_count: 3 },
    page([ci]),
    page([classify]),
    page([classify, classify]),
    page([ci, ci, classify]),
    page([{ ...ci, run_id: 1 }, classify]),
    page([ci, { ...classify, run_attempt: 2 }]),
    page([{ ...ci, conclusion: "failure" }, classify]),
    page([
      ci,
      { ...classify, steps: [{ ...selected, conclusion: "skipped" }] },
    ]),
  ])
    assert.equal(
      await fixture([[source()]], { jobs }).check(),
      "full",
      JSON.stringify(jobs),
    );
});

test("waiting and post-job rechecks preserve failures even across cancelled edits", async () => {
  const pending = source({ status: "in_progress", conclusion: null });
  const green = source();
  const red = source({ conclusion: "failure" });
  const stop = edit(5, "cancelled");
  assert.equal(await fixture([[pending]]).check(), "full");
  for (const [history, expected] of [
    [[[pending], [pending], [green]], 2],
    [[[pending], [red]], "failed"],
    [[[green], [red]], "failed"],
    [
      [
        [pending, stop],
        [red, stop],
      ],
      "failed",
    ],
    [[[green, stop]], "full"],
    [[[source({ conclusion: "cancelled" }), stop]], "full"],
    [[[red, stop, edit(7)]], "full"],
    [[[green], [{ ...edit(3), run_attempt: 2 }, green]], "full"],
    [
      [[green], [source({ id: 3, run_number: 6, run_attempt: 2 }), green]],
      "full",
    ],
    [[[green], [source({ id: 3 })]], "full"],
  ])
    assert.equal(await fixture(history, { wait: true }).check(), expected);
});

test("an edit retry or changed source loses its previous qualification", async () => {
  const stale = fixture([[source()]], { attempt: 2 });
  assert.equal(await stale.check(), "full");
  const retry = fixture([[source()]], { attempt: 2, reportedAttempt: 2 });
  assert.equal(await retry.check(), "full");
  for (const expected of [2, undefined])
    await assert.rejects(retry.finish(expected, 1), /Re-run all jobs/);
  await retry.finish();
  for (const gate of [
    retry,
    fixture([[source({ run_attempt: 2 })]]),
    fixture([[source(), source({ id: 3, conclusion: "failure" })]]),
  ]) {
    await assert.rejects(gate.finish(2), /source qualification changed/);
  }
});

test("fallback on missing history still checks the live target after lookup and at the final gate", async () => {
  const failure = new Error("history unavailable");
  const moved = { ...target, merge_commit_sha: "moved" };
  for (const history of [[], [source({ status: "in_progress" })], [source()]]) {
    await assert.rejects(
      fixture([history], { targets: [target, moved] }).check(),
      /target changed/,
    );
  }
  assert.equal(await fixture([failure]).check(), "full");
  for (const [live, reason] of [
    [{ ...target, merge_commit_sha: "moved" }, /target changed/],
    [{ ...target, base: { ...pr.base, ref: "other" } }, /target changed/],
    [new Error("target unavailable"), /target unavailable/],
  ]) {
    await assert.rejects(
      fixture([failure], { targets: [target, live] }).check(),
      reason,
    );
    await assert.rejects(fixture([], { targets: [live] }).finish(), reason);
  }
});

test("a newer test-merge base requires confirmation from the named branch before and after selection", async () => {
  const base = "new-base";
  const current = { base_commit: { sha: base }, status: "behind" };
  const updated = { ...target, base: { ...pr.base, sha: base } };
  const sourceRun = source({ pull_requests: [updated] });
  const check = (comparisons, targets = [target, updated]) =>
    fixture([[source()], [sourceRun]], { base, comparisons, targets });
  assert.equal(
    await fixture([[]], { base, comparisons: [current] }).check(),
    "full",
  );
  const valid = check([current]);
  assert.equal(await valid.check(), 2);
  await valid.finish(2);
  await assert.rejects(
    check(
      [current],
      [{ ...updated, base: { ...pr.base, sha: "unrelated" } }],
    ).finish(2),
    /target changed/,
  );
  for (const invalid of [
    { ...current, base_commit: { sha: "moved" } },
    ...["ahead", "diverged", "identical"].map((status) => ({
      ...current,
      status,
    })),
    new Error("comparison unavailable"),
  ]) {
    const error =
      invalid instanceof Error ? /comparison unavailable/ : /Stale test merge/;
    await assert.rejects(check([invalid, current]).check(), error);
    await assert.rejects(check([current, invalid]).check(), error);
    await assert.rejects(check([invalid]).finish(2), error);
    await assert.rejects(check([invalid]).finish(), error);
  }
});

test("the classifier and gate qualify a depth-one merge, publish only verified IDs and link failed source checks", () => {
  const gh = join(root, "gh.cjs");
  const event = join(root, "event");
  const out = join(root, "output");
  const script = join(import.meta.dirname, "verify-pr-source.mjs");
  writeFileSync(
    gh,
    `
    const childProcess = require("node:child_process");
    const exec = childProcess.execFileSync;
    const pages = JSON.parse(process.env.PAGES);
    const repository = "repos/test/app/";
    childProcess.execFileSync = (cmd, args, ...options) => {
      if (cmd !== "gh") return exec(cmd, args, ...options);
      const [action, endpoint] = args;
      if (action !== "api" || !endpoint.startsWith(repository))
        throw new Error("Unexpected gh request: " + args.join(" "));
      const replies = pages[endpoint.slice(repository.length)];
      if (endpoint.includes("/runs?")) {
        // Exercise a real child process: a full GitHub history page can exceed 1 MiB.
        const response = { ...replies[0], metadata: "x".repeat(1024 * 1024) };
        return exec(process.execPath, ["-e", "process.stdin.pipe(process.stdout)"], {
          ...options[0], input: JSON.stringify(response),
        });
      }
      return JSON.stringify(endpoint.includes("/jobs?") ? replies.shift() : replies[0]);
    };
    require("node:module").syncBuiltinESMExports();
 `,
  );
  const other = source({ id: 8, pull_requests: [{ ...pr, number: 12 }] });
  const good = [edit(5), edit(1), other, source({ id: 7 })];
  function run({ history = good, pull = pr, merge = sha, confirm } = {}) {
    writeFileSync(event, JSON.stringify({ pull_request: pull }));
    writeFileSync(out, "");
    const args = confirm === undefined ? [] : ["confirm-target"];
    const result = spawnSync(
      process.execPath,
      ["--require", gh, script, ...args],
      {
        cwd: checkout,
        encoding: "utf8",
        env: {
          ...process.env,
          GITHUB_REPOSITORY: "test/app",
          GITHUB_SHA: merge,
          GITHUB_EVENT_PATH: event,
          GITHUB_RUN_ID: "99",
          GITHUB_RUN_ATTEMPT: "1",
          GITHUB_OUTPUT: out,
          CLASSIFIER_ATTEMPT: "1",
          VERIFIED_SOURCE_RUN: confirm,
          PAGES: JSON.stringify(routes([history], { id: 7 })),
        },
      },
    );
    assert.ifError(result.error);
    return { ...result, output: readFileSync(out, "utf8") };
  }
  assert.equal(
    checkoutBase({ ...pr, base: { sha: "lagging" } }, sha, checkout),
    pr.base.sha,
  );
  const success = run();
  assert.equal(success.status, 0, success.stderr);
  assert.equal(success.output, "edit-attempt=1\nsource-run=7\n");
  const confirmed = run({ confirm: 7 });
  assert.equal(confirmed.status, 0, confirmed.stderr);
  assert.equal(confirmed.output, "");
  const changed = run({ confirm: 3 });
  assert.equal(changed.status, 1);
  assert.match(changed.stderr, /source qualification changed/);
  const fallback = run({ history: [] });
  assert.equal(fallback.status, 0, fallback.stderr);
  assert.equal(fallback.output, "edit-attempt=1\n");
  const failed = run({
    history: [edit(8, "failure"), source({ conclusion: "failure" })],
  });
  assert.equal(failed.status, 1);
  assert.equal(failed.output, "edit-attempt=1\n");
  assert.ok(
    failed.stdout
      .split("\n")
      .includes(`Failed source CI: ${source().html_url}/attempts/1`),
  );
  for (const bad of [
    { merge: pr.base.sha },
    { pull: { ...pr, head: pr.base } },
  ]) {
    const stale = run(bad);
    assert.equal(stale.status, 1);
    assert.match(stale.stderr, /Stale test merge/);
    assert.equal(stale.output, "");
  }
});
