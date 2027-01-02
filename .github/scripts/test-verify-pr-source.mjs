import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, before, after } from "node:test";
import { pathToFileURL } from "node:url";
import { failedChecks } from "./check-ci-results.mjs";
import { confirmEdit, verifyEdit } from "./verify-pr-source.mjs";
import {
  fixtureGit,
  gitFixtureEnv,
} from "../../plugins/codex-security/mcp-app/tests/support/git-fixture.mjs";

const env = gitFixtureEnv();
let root, checkout, pr, target, sha;
before(() => {
  root = mkdtempSync(join(tmpdir(), "ci-source-"));
  checkout = join(root, "shallow");
  const git = (...args) => fixtureGit(root, args);
  git("init", "--quiet", "-b", "main");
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
    state: "open",
    base: { ref: "main", sha: base, repo: { id: 1 } },
    head: { ref: "feature", sha: head, repo: { id: 1 } },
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
  const current = {
    ...edit(99),
    pull_requests: [options.pull ?? pr],
    run_attempt: options.reportedAttempt ?? 1,
    ...options.current,
  };
  const runs = `actions/workflows/node-ci.yml/runs?event=pull_request&head_sha=${pr.head.sha}&per_page=100`;
  const compare = `compare/refs%2Fheads%2Fmain...${options.pull?.base.sha ?? pr.base.sha}?per_page=1`;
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
  const pages = { ...routes(history, options), ...options.pages };
  function api(path) {
    const replies = pages[path];
    if (!replies?.length) throw new Error("Unexpected path: " + path);
    const result = replies.length > 1 ? replies.shift() : replies[0];
    if (result instanceof Error) throw result;
    return result;
  }
  const { base = pr.base.sha, attempt = 1, wait = false } = options;
  const input = {
    pr: options.pull ?? pr,
    sha,
    base,
    baseRef: options.baseRef,
    retarget: options.retarget,
    runId: 99,
    runAttempt: attempt,
    api,
  };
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

function approvedFork() {
  const pull = { ...pr, head: { ...pr.head, repo: { id: 2 } } };
  const fork = {
    pull_requests: [],
    repository: pull.base.repo,
    head_repository: pull.head.repo,
    head_branch: pull.head.ref,
    run_attempt: 2,
  };
  const initial = source(fork);
  const previous = { ...edit(8), ...fork };
  const jobs = [ci, classify].map((job) => ({ ...job, run_attempt: 2 }));
  const approval = {
    head_sha: pr.head.sha,
    run_attempt: 1,
    status: "completed",
    conclusion: "action_required",
  };
  const pages = {};
  for (const id of [2, 8, 99]) {
    const path = `actions/runs/${id}/attempts/1`;
    pages[path] = [{ ...approval, id }];
    pages[`${path}/jobs?per_page=1`] = [page([])];
  }
  const options = {
    pull,
    targets: [{ ...pull, merge_commit_sha: sha }],
    current: fork,
    attempt: 2,
    jobs: page(jobs),
    pages,
  };
  return { initial, green: [initial, previous], approval, options };
}

test("a fork edit waits for the first execution after approval and propagates its result", async () => {
  const { initial, green, options } = approvedFork();
  const pending = { ...initial, status: "in_progress", conclusion: null };
  const waiting = fixture([[pending], green], { ...options, wait: true });
  assert.equal(await waiting.check(), initial.id);
  await waiting.finish(initial.id);
  await assert.rejects(waiting.finish(initial.id, 1), /Re-run all jobs/);
  const red = { ...initial, conclusion: "failure" };
  assert.equal(await fixture([[red]], options).check(), "failed");
  await assert.rejects(
    fixture([[red]], options).finish(initial.id),
    /source qualification changed/,
  );
});

test("a fork without PR associations still has to match both repositories, branch and merge", async () => {
  const { initial, options } = approvedFork();
  const { pull } = options;
  for (const change of [
    { repository: pull.head.repo },
    { head_repository: pull.base.repo },
    { head_branch: "other" },
    { display_title: "Source CI · PR #43 → main" },
    { pull_requests: [{ ...pull, base: { ...pull.base, ref: "other" } }] },
    { referenced_workflows: [] },
    { referenced_workflows: [{ ref: "refs/pull/43/merge", sha }] },
    { referenced_workflows: [{ ref: "refs/pull/42/merge", sha: "other" }] },
    { run_attempt: 3 },
  ]) {
    const run = { ...initial, ...change };
    assert.equal(await fixture([[run]], options).check(), "full");
    await assert.rejects(
      fixture([[run]], options).finish(initial.id),
      /source qualification changed/,
    );
  }
});

test("attempt 2 requires proof that no jobs ran before approval on the source and every edit", async () => {
  const { initial, green, approval, options } = approvedFork();
  for (const id of [2, 8, 99]) {
    const path = `actions/runs/${id}/attempts/1`;
    for (const evidence of [
      { [path]: [new Error("missing approval")] },
      { [path]: [{ ...approval, id, conclusion: "failure" }] },
      { [path]: [{ ...approval, id, head_sha: "different" }] },
      { [path]: [{ ...approval, id: 20 }] },
      { [`${path}/jobs?per_page=1`]: [page([ci])] },
      { [`${path}/jobs?per_page=1`]: [{ jobs: [], total_count: 1 }] },
    ]) {
      const retry = fixture([green], {
        ...options,
        pages: { ...options.pages, ...evidence },
      });
      assert.equal(await retry.check(), "full");
      await assert.rejects(
        retry.finish(initial.id),
        /source qualification changed|missing approval/,
      );
    }
  }
  const { jobs } = options.jobs;
  for (const mixed of [
    [ci, jobs[1]],
    [jobs[0], classify],
  ]) {
    const retry = fixture([green], { ...options, jobs: page(mixed) });
    assert.equal(await retry.check(), "full");
    await assert.rejects(
      retry.finish(initial.id),
      /source qualification changed/,
    );
  }
});

test("both gate and classifier jobs must succeed in the first source execution with genuine selection", async () => {
  for (const jobs of [
    { ...page([ci, classify]), total_count: 3 },
    page([ci]),
    page([classify]),
    page([ci, classify, classify]),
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
  const moved = { ...current, base_commit: { sha: "moved" } };
  const stale = /Stale test merge/;
  for (const status of ["ahead", "diverged", "identical"])
    await assert.rejects(check([{ ...current, status }]).check(), stale);
  await assert.rejects(check([moved, current]).check(), stale);
  await assert.rejects(check([current, moved]).check(), stale);
  await assert.rejects(check([moved]).finish(2), stale);
  await assert.rejects(check([moved]).finish(), stale);
  await assert.rejects(
    check([new Error("comparison unavailable")]).check(),
    /comparison unavailable/,
  );
});

test("stack edits verify the previous preview but identify runs by the stack destination", async () => {
  const stack = { number: 7, position: 2, base: { ref: "main", sha: "main" } };
  const branch = { ...pr.base, ref: "topic/first", sha: "first-head" };
  const pull = { ...pr, stack, base: branch };
  const live = { ...pr, base: branch, merge_commit_sha: sha };
  const previous = {
    number: 31,
    state: "open",
    head: branch,
    base: stack.base,
  };
  const entries = {
    number: 7,
    base: { ref: "main" },
    open: true,
    pull_requests: [previous, pull],
  };
  const preview = { sha: pr.base.sha, parents: [{ sha: "main" }, branch] };
  const ref = "commits/refs%2Fpull%2F31%2Fmerge?per_page=1";
  const tip = "git/ref/heads/topic%2Ffirst";
  const original = source({ pull_requests: [pull] });
  function check(rows = [original], pages = {}, options = {}) {
    return fixture([rows], {
      pull,
      baseRef: "main",
      targets: [live],
      pages: {
        "stacks/7": [entries],
        "git/ref/heads/main": [{ object: stack.base }],
        [ref]: [preview],
        [tip]: [{ object: branch }],
        ...pages,
      },
      ...options,
    });
  }
  const inline = check([original], { "pulls/42": [{ ...live, stack }] });
  assert.equal(await inline.check(), 2);
  const root = fixture([[source()]], {
    pull: { ...pr, stack: { number: 7, base: pr.base } },
    baseRef: "main",
    pages: {
      "stacks/7": [{ ...entries, pull_requests: [pr] }],
      "git/ref/heads/main": [{ object: pr.base }],
    },
  });
  assert.equal(await root.check(), 2);
  await root.finish(2);
  const bottom = { ...branch, ref: "bottom", sha: "bottom-head" };
  const first = { ...previous, number: 30, head: bottom };
  const merge = { sha: "bottom-preview", parents: [stack.base, bottom] };
  const chain = check([original], {
    "stacks/7": [
      {
        ...entries,
        pull_requests: [first, { ...previous, base: bottom }, pull],
      },
    ],
    [ref]: [{ ...preview, parents: [{ sha: merge.sha }, branch] }],
    "git/ref/heads/bottom": [{ object: bottom }],
    "commits/refs%2Fpull%2F30%2Fmerge?per_page=1": [merge],
  });
  assert.equal(await chain.check(), 2);
  // The middle preview still references the old bottom preview.
  merge.sha = "new-preview";
  await assert.rejects(chain.finish(2), /Stale test merge/);
  await assert.rejects(chain.check(), /Stale test merge/);
  const valid = check([original, { ...edit(3), pull_requests: [pull] }]);
  assert.equal(await valid.check(), 2);
  await valid.finish(2);
  assert.equal(
    await check([{ ...original, conclusion: "failure" }]).check(),
    "failed",
  );
  assert.equal(await check([original, original]).check(), "full");
  const cancelled = {
    ...original,
    id: 1,
    run_number: 4,
    conclusion: "cancelled",
    updated_at: "2026-01-01T00:01:00Z",
  };
  const replacement = { ...original, created_at: "2026-01-01T00:00:30Z" };
  const concurrent = check([cancelled, replacement]);
  assert.equal(await concurrent.check(), 2);
  await concurrent.finish(2);
  assert.equal(
    await check([cancelled, { ...replacement, conclusion: "failure" }]).check(),
    "failed",
  );
  for (const earlier of [
    { ...cancelled, updated_at: "2026-01-01T00:00:10Z" },
    { ...cancelled, conclusion: "failure" },
    { ...cancelled, run_attempt: 2 },
    { ...cancelled, referenced_workflows: [] },
    { ...cancelled, pull_requests: [pr] },
  ])
    assert.equal(await check([earlier, replacement]).check(), "full");
  assert.equal(await check([original], {}, { retarget: true }).check(), "full");
  assert.equal(
    await check([
      { ...original, display_title: "Source CI · PR #42 → topic/first" },
    ]).check(),
    "full",
  );
  assert.equal(
    await check([{ ...original, pull_requests: [pr] }]).check(),
    "full",
  );

  for (const pages of [
    { "pulls/42": [target] },
    { "pulls/42": [{ ...live, state: "closed" }] },
    {
      "pulls/42": [
        {
          ...live,
          stack: { ...stack, base: { ...stack.base, sha: "new-main" } },
        },
      ],
    },
    { "git/ref/heads/main": [{ object: { sha: "new-main" } }] },
    { "stacks/7": [{ ...entries, open: false }] },
    { "stacks/7": [{ ...entries, number: 8 }] },
    { "stacks/7": [{ ...entries, base: { ref: "other" } }] },
    { "stacks/7": [{ ...entries, pull_requests: [previous] }] },
    { "stacks/7": [{ ...entries, pull_requests: [pull] }] },
    {
      "stacks/7": [
        { ...entries, pull_requests: [{ ...previous, head: pr.base }, pull] },
      ],
    },
    { [ref]: [{ ...preview, sha: "other-preview" }] },
    { [ref]: [{ ...preview, parents: [{ sha: "old-main" }, branch] }] },
    {
      [ref]: [{ ...preview, parents: [{ sha: "main" }, { sha: "old-head" }] }],
    },
    { [tip]: [{ object: { sha: "new-head" } }] },
  ])
    await assert.rejects(check([original], pages).check(), /changed/);
  await assert.rejects(
    check([], { [ref]: [{ ...preview, sha: "moved" }] }).finish(),
    /Stale test merge/,
  );
  await assert.rejects(
    check([], { [ref]: [preview, { ...preview, sha: "moved" }] }).check(),
    /Stale test merge/,
  );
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
    // Simulate a busy queue without sleeping on the runner.
    let elapsed = 0;
    Date.now = () => elapsed;
    require("node:timers/promises").setTimeout = async (_, value) => {
      elapsed = 36 * 60_000;
      return value;
    };
    childProcess.execFileSync = (cmd, args, ...options) => {
      if (cmd !== "gh") return exec(cmd, args, ...options);
      const [action, endpoint] = args;
      if (action !== "api" || !endpoint.startsWith(repository))
        throw new Error("Unexpected gh request: " + args.join(" "));
      const replies = pages[endpoint.slice(repository.length)];
      const json = JSON.stringify(replies.length > 1 || endpoint.includes("/jobs?") ? replies.shift() : replies[0]);
      if (!endpoint.includes("/runs?")) return json;
      // Send a history page larger than the default 1 MiB through a real child process.
      return exec(process.execPath, ["-e", "process.stdin.pipe(process.stdout)"], {
        ...options[0], input: json.padStart(1024 * 1024 + 1),
      });
    };
    require("node:module").syncBuiltinESMExports();
 `,
  );
  const other = source({ id: 8, pull_requests: [{ ...pr, number: 12 }] });
  const good = [edit(5), edit(1), other, source({ id: 7 })];
  function run({
    history = good,
    polls = [],
    pull = pr,
    merge = sha,
    confirm,
    changes,
  } = {}) {
    writeFileSync(event, JSON.stringify({ pull_request: pull, changes }));
    writeFileSync(out, "");
    const args = confirm === undefined ? [] : ["confirm-target"];
    const result = spawnSync(
      process.execPath,
      ["--require", gh, script, ...args],
      {
        cwd: checkout,
        encoding: "utf8",
        env: {
          ...env,
          GITHUB_REPOSITORY: "test/app",
          GITHUB_BASE_REF: "main",
          GITHUB_SHA: merge,
          GITHUB_EVENT_PATH: event,
          GITHUB_RUN_ID: "99",
          GITHUB_RUN_ATTEMPT: "1",
          GITHUB_OUTPUT: out,
          CLASSIFIER_ATTEMPT: "1",
          VERIFIED_SOURCE_RUN: confirm,
          PAGES: JSON.stringify(
            routes([...polls, history], {
              id: 7,
              pull,
              comparisons: [
                { base_commit: { sha: pr.base.sha }, status: "behind" },
              ],
              targets: [{ ...pull, merge_commit_sha: sha }],
            }),
          ),
        },
      },
    );
    assert.ifError(result.error);
    return { ...result, output: readFileSync(out, "utf8") };
  }
  const lagging = { ...pr, base: { ...pr.base, sha: "lagging" } };
  const success = run({ pull: lagging });
  assert.equal(success.status, 0, success.stderr);
  assert.equal(success.output, "edit-attempt=1\nsource-run=7\n");
  const pending = source({ id: 7, status: "in_progress", conclusion: null });
  const queued = run({ polls: [[pending], [pending]] });
  assert.equal(queued.status, 0, queued.stderr);
  assert.equal(queued.output, success.output);
  const outputs = Object.fromEntries(
    success.output
      .trim()
      .split("\n")
      .map((line) => line.split("=")),
  );
  const gate = (result) =>
    failedChecks({ "classify-changes": { result, outputs } });
  assert.deepEqual(gate("success"), []);
  for (const result of ["failure", "cancelled", "skipped"])
    assert.deepEqual(gate(result), ["classify-changes"]);
  const confirmed = run({ confirm: outputs["source-run"] });
  assert.equal(confirmed.status, 0, confirmed.stderr);
  assert.equal(confirmed.output, "");
  const changed = run({ confirm: 3 });
  assert.equal(changed.status, 1);
  assert.match(changed.stderr, /source qualification changed/);
  const fallback = run({ history: [] });
  assert.equal(fallback.status, 0, fallback.stderr);
  assert.equal(fallback.output, "edit-attempt=1\n");
  const changes = { base: { ref: { from: "old-target" } } };
  const retarget = run({ changes });
  assert.equal(retarget.status, 0, retarget.stderr);
  assert.equal(retarget.output, "edit-attempt=1\n");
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
    { changes, pull: { ...pr, base: { ...pr.base, sha: "old" } } },
    { changes, pull: { ...pr, head: pr.base } },
  ]) {
    const stale = run(bad);
    assert.equal(stale.status, 1);
    assert.match(stale.stderr, /Stale test merge/);
    assert.equal(stale.output, "");
  }
});
