import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { createGitRepository } from "../../sdk/typescript/scripts/release-pr.mjs";
import {
  renderProgress,
  updateReleaseProgress,
  watchReleaseProgress,
} from "./release-progress.mjs";
const sha = "a".repeat(40);
const automationSha = "b".repeat(40);
const marker = "<!-- codex-security-release-progress -->";
const pull = {
  number: 42,
  title: "chore(release): 99.1.2",
  merged_at: "2026-01-01T00:00:00Z",
  base: { ref: "main" },
};

function outcome(conclusion) {
  return { status: conclusion ? "completed" : "in_progress", conclusion };
}

function run(id, name, { conclusion = null, ...extra } = {}) {
  const title = name === "node-github-release" ? "Publish npm-v99.1.2" : name;
  return {
    id,
    name: title,
    path: `.github/workflows/${name}.yml`,
    head_sha: sha,
    head_branch: name === "node-release" ? "npm-v99.1.2" : "main",
    event: name === "node-ci" ? "push" : "workflow_dispatch",
    display_title: title,
    html_url: `https://github.com/example/security-tool/actions/runs/${id}`,
    created_at: `2026-01-01T00:${String(id).padStart(2, "0")}:00Z`,
    ...outcome(conclusion),
    ...extra,
  };
}

function job(name, conclusion = "success") {
  return { name, ...outcome(conclusion) };
}

const commentPath = "issues/42/comments";
const tagPath = "git/ref/tags/npm-v99.1.2";
const bot = { login: "github-actions[bot]" };
const pullsPath = (commit) => `commits/${commit}/pulls?per_page=100`;
const jobsPath = (id, page = 1) =>
  `actions/runs/${id}/jobs?filter=latest&per_page=100&page=${page}`;

function fixture(repo) {
  const comments = [];
  const writes = [];
  const responses = {
    [pullsPath(sha)]: [pull],
    [tagPath]: { object: { type: "commit", sha } },
    [`${commentPath}?per_page=100`]: comments,
  };
  const read = async (path) => {
    assert.ok(path in responses, `Unexpected GET ${path}`);
    const value = responses[path];
    if (value instanceof Error) throw value;
    return structuredClone(value);
  };
  const github = {
    list: read,
    async request(method, path, body) {
      if (method === "GET") return read(path);
      writes.push({ method, path, body });
      switch (`${method} ${path}`) {
        case "POST actions/workflows/release-progress.yml/dispatches":
          return;
        case `POST ${commentPath}`:
          comments.push({ id: 101, user: bot, ...body });
          return;
        case "PATCH issues/comments/101":
          Object.assign(
            comments.find(({ id }) => id === 101),
            body,
          );
          return;
        default:
          assert.fail(`Unexpected ${method} ${path}`);
      }
    },
  };
  const jobs = (id, items) => {
    responses[jobsPath(id)] = { total_count: items.length, jobs: items };
  };
  const approval = (id, name) => {
    responses[`actions/runs/${id}/pending_deployments`] = name
      ? [{ environment: { name } }]
      : [];
  };
  return {
    responses,
    comments,
    writes,
    jobs,
    approval,
    setRun(id, name, extra) {
      const input = run(id, name, extra);
      responses[`actions/runs/${id}`] = input;
      if (name !== "node-ci") jobs(id, []);
      approval(id, null);
      return input;
    },
    complete(id, conclusion) {
      Object.assign(responses[`actions/runs/${id}`], outcome(conclusion));
    },
    update: (id) => updateReleaseProgress(github, id, repo),
    watch: (id, wait = () => assert.fail("unexpected poll")) =>
      watchReleaseProgress(github, id, wait),
    body: () => comments.find(({ id }) => id === 101)?.body,
  };
}

test("an incomplete job page stops polling and leaves the progress comment intact", async () => {
  const f = fixture();
  f.setRun(1, "node-release");
  await f.update(1);
  const previous = f.body();
  const writes = f.writes.length;
  f.responses[jobsPath(1)] = { total_count: 2, jobs: [job("verify")] };
  f.responses[jobsPath(1, 2)] = { total_count: 2, jobs: [] };

  await assert.rejects(
    () => f.update(1),
    /Incomplete GitHub job listing for run 1/,
  );
  assert.equal(f.body(), previous);
  assert.equal(f.writes.length, writes);
});

test("ignores CI with no associated merged version bump on main", async () => {
  const f = fixture();
  f.responses[pullsPath(sha)] = [
    { ...pull, title: "fix: 99.1.2" },
    { ...pull, title: "chore(release): improve automation" },
    { ...pull, merged_at: null },
    { ...pull, base: { ref: "feature" } },
  ];
  f.setRun(1, "node-ci");
  assert.equal((await f.update(1)).action, "ignored");
  assert.deepEqual(f.writes, []);
});

test("accepts stable version-bump titles with breaking-change markers", async () => {
  for (const title of [
    "chore(release)!: 99.1.2",
    "release!: 99.1.2",
    "release(npm): 99.1.2",
  ]) {
    const f = fixture();
    f.responses[pullsPath(sha)] = [{ ...pull, title }];
    f.setRun(1, "node-ci");
    assert.equal((await f.update(1)).action, "created");
  }
});

test("queued or cancelled duplicates cannot hide an active protected approval", async () => {
  for (const [workflow, environment, active, queued] of [
    ["node-release", "npm", "waiting", "pending"],
    ["node-github-release", "container", "in_progress", "queued"],
  ]) {
    const f = fixture();
    const first = f.setRun(1, workflow, { status: active });
    const duplicate = f.setRun(2, workflow, {
      status: queued,
      run_started_at: "2026-01-01T00:03:00Z",
    });
    f.approval(1, environment);
    const label = `Waiting for ${environment} approval | [View run](${first.html_url})`;
    await f.update(2);
    await f.update(1);
    assert.ok(f.body().includes(label));
    assert.equal((await f.update(2)).action, "unchanged");
    f.complete(2, "cancelled");
    assert.equal((await f.update(2)).action, "unchanged");
    f.complete(1, "success");
    Object.assign(duplicate, outcome(null));
    await f.update(2);
    assert.ok(f.body().includes(`Running | [View run](${duplicate.html_url})`));
  }
});

test("a new attempt of an older run supersedes a newer cancelled run", async () => {
  const f = fixture();
  const older = f.setRun(1, "node-release", { conclusion: "failure" });
  f.setRun(2, "node-release", { conclusion: "cancelled" });
  await f.update(2);
  Object.assign(older, {
    run_attempt: 2,
    run_started_at: "2026-01-01T00:03:00Z",
    ...outcome("success"),
  });
  f.jobs(1, [job("verify"), job("publish")]);
  await f.update(1);
  assert.match(f.body(), /"node-release":1/u);
  assert.match(f.body(), /Protected npm publication \| Passed/u);
  await f.update(2);
  assert.match(f.body(), /"node-release":1/u);
});

test("successful verified recovery completes despite a failed npm retry", async () => {
  const f = fixture();
  f.setRun(2, "node-release", { conclusion: "failure" });
  f.jobs(2, [job("verify", "failure")]);
  await f.update(2);
  f.setRun(3, "node-github-release", { conclusion: "success" });
  f.jobs(3, [job("release status")]);
  await f.update(3);
  assert.match(f.body(), /## Automated release complete/u);
  assert.match(f.body(), /Release verification \| Failed/u);
});

test("completed prerequisites do not claim that later checks or Action publication passed", () => {
  const body = renderProgress(
    {
      "node-release": run(2, "node-release"),
      "node-github-release": run(3, "node-github-release"),
    },
    {
      "node-release": [job("native / bundle")],
      "node-github-release": [
        job("verify matching Action"),
        job("publish matching container / source"),
        job(
          "publish matching container / promote-verified-and-attested-release",
        ),
      ],
    },
    false,
  );
  assert.match(body, /Release verification \| Running/u);
  assert.match(body, /GitHub Action \| Waiting to publish/u);
  assert.match(body, /Container image \| Running/u);
});

test("keeps the published container result on a historical failed release", () => {
  for (const promotion of ["skipped", "success"]) {
    const body = renderProgress(
      {
        "node-github-release": run(3, "node-github-release", {
          conclusion: "failure",
        }),
      },
      {
        "node-github-release": [
          job("publish matching container / source"),
          job(
            "publish matching container / promote-verified-and-attested-release",
            promotion,
          ),
          job("verify matching Action", "failure"),
          job("publish matching Action", "skipped"),
        ],
      },
      false,
    );
    assert.match(body, /Container image \| Passed/u);
    assert.match(body, /GitHub Action \| Failed/u);
  }
});

test("reports an independent Action rebuild failure or running state before a skipped publisher", () => {
  for (const [conclusion, expected] of [
    ["failure", "Failed"],
    [null, "Running"],
  ]) {
    const body = renderProgress(
      { "node-github-release": run(3, "node-github-release") },
      {
        "node-github-release": [
          job("verify matching Action"),
          job("independently rebuild matching Action", conclusion),
          job("publish matching Action", "skipped"),
        ],
      },
      false,
    );
    assert.match(body, new RegExp(`GitHub Action \\| ${expected}`, "u"));
  }
});

test("observer follows protected approval through completion without workflow events", async () => {
  const f = fixture();
  f.setRun(2, "node-release").path += "@npm-v99.1.2";
  let waits = 0;
  await f.watch(2, async (milliseconds) => {
    assert.equal(milliseconds, 30_000);
    waits += 1;
    if (waits === 2) f.approval(2, "npm");
    if (waits === 4) f.complete(2, "success");
  });
  assert.equal(waits, 4);
  assert.equal(f.writes.length, 3);
  // An observer starting after completion must dispatch once without polling.
  await f.watch(2);
  assert.equal(f.writes.length, 4);
  for (const request of f.writes) {
    assert.equal(
      request.path,
      "actions/workflows/release-progress.yml/dispatches",
    );
    assert.deepEqual(request.body, {
      ref: "main",
      inputs: { "run-id": "2" },
    });
  }
  assert.equal(f.comments.length, 0);
});

test("tracks protected container approval and failed reusable workflow jobs", async () => {
  const f = fixture();
  f.setRun(3, "node-github-release").path += "@main";
  f.jobs(3, [job("publish matching container / source")]);
  f.approval(3, "container");
  await f.update(3);
  assert.match(f.body(), /Container image \| Waiting for container approval/u);
  assert.match(f.body(), /Approve the protected \*\*container\*\* deployment/u);
  f.writes.length = 0;
  await f.watch(3, async () => {
    f.approval(3, null);
    f.complete(3, "failure");
    f.jobs(3, [
      job("publish matching container / source"),
      job("publish matching container / publish-linux-amd64", "failure"),
      job("release status", "skipped"),
    ]);
  });
  assert.equal(f.writes.length, 2);
  await f.update(3);
  assert.match(f.body(), /Container image \| Failed/u);
  assert.match(f.body(), /Final release status \| Failed/u);
  assert.doesNotMatch(f.body(), /## Automated release complete/u);
});

test("keeps one bot comment across CI, verification and approval, preserving human comments", async () => {
  const f = fixture();
  const human = {
    id: 99,
    user: { login: "maintainer" },
    body: `${marker}\nMy notes`,
  };
  f.comments.push(human);
  f.setRun(1, "node-ci").path += "@main";
  await f.watch(1);
  assert.deepEqual(f.writes, []);
  assert.equal((await f.update(1)).action, "created");
  f.complete(1, "success");
  f.setRun(2, "node-release", { status: "waiting" }).path += "@npm-v99.1.2";
  f.jobs(2, [job("verify")]);
  f.approval(2, "npm");
  assert.equal((await f.update(2)).action, "updated");
  assert.equal(f.comments.length, 2);
  assert.match(f.body(), /Post-merge CI \| Passed/u);
  assert.match(f.body(), /Release verification \| Passed/u);
  assert.match(f.body(), /npm deployment \| Waiting for npm approval/u);
  assert.match(f.body(), /see what the waiting job will do/u);
  f.jobs(2, [
    job("verify"),
    job("Verify existing npm release", "skipped"),
    job("Publish npm and container images", null),
  ]);
  assert.equal((await f.update(2)).action, "updated");
  assert.match(
    f.body(),
    /Release approval and npm publication \| Waiting for npm approval/u,
  );
  assert.match(
    f.body(),
    /publish the npm package and its matching container images/u,
  );
  assert.match(f.body(), /runs\/2/u);
  assert.deepEqual(
    f.writes.map((request) => request.method),
    ["POST", "PATCH", "PATCH"],
  );
  assert.equal((await f.update(2)).action, "unchanged");
  assert.equal(f.writes.length, 3);
  assert.equal(human.body, `${marker}\nMy notes`);
});

test("tracks approval and completion of existing npm release verification", async () => {
  const f = fixture();
  f.setRun(2, "node-release", { status: "waiting" });
  f.jobs(2, [
    job("verify"),
    job("Publish npm and container images", "skipped"),
    job("Verify existing npm release", null),
  ]);
  f.approval(2, "npm");
  await f.update(2);
  assert.match(
    f.body(),
    /Existing npm release verification \| Waiting for npm approval/u,
  );
  assert.match(
    f.body(),
    /verify the existing npm package and its signed provenance/u,
  );
  f.approval(2, null);
  f.jobs(2, [job("verify"), job("Verify existing npm release")]);
  await f.update(2);
  assert.match(f.body(), /Existing npm release verification \| Passed/u);
  assert.match(f.body(), /Container image \| Not started/u);
});

test("follows a release tagged on a successful fix back to its version-bump PR", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "release-progress-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const git = (...args) =>
    execFileSync("git", ["-C", root, ...args], { encoding: "utf8" }).trim();
  git("init", "--initial-branch=main");
  git("config", "user.name", "Release Test");
  git("config", "user.email", "release@example.invalid");
  mkdirSync(join(root, "sdk/typescript"), { recursive: true });
  const commit = (version, description) => {
    writeFileSync(
      join(root, "sdk/typescript/package.json"),
      JSON.stringify({ name: "@openai/codex-security", version, description }),
    );
    git("add", ".");
    git("commit", "-m", description);
    return git("rev-parse", "HEAD");
  };
  commit("99.1.1", "previous release");
  const bump = commit("99.1.2", "version bump");
  const fix = commit("99.1.2", "fix release verification");
  const f = fixture(createGitRepository(root));
  f.responses[pullsPath(bump)] = [pull];
  f.responses[pullsPath(fix)] = [
    { ...pull, number: 43, title: "fix: release verification" },
  ];
  f.responses[tagPath] = { object: { type: "commit", sha: fix } };
  f.setRun(1, "node-ci", { head_sha: bump, conclusion: "failure" });
  await f.update(1);
  assert.match(f.body(), /Post-merge CI \| Failed/u);
  f.setRun(2, "node-release", { head_sha: fix, status: "waiting" });
  f.jobs(2, [job("verify"), job("publish", null)]);
  f.approval(2, "npm");
  assert.equal((await f.update(2)).action, "updated");
  assert.equal(f.comments.length, 1);
  assert.match(f.body(), /Post-merge CI \| Not recorded/u);
  assert.match(
    f.body(),
    /Protected npm publication \| Waiting for npm approval/u,
  );
  assert.match(f.body(), /Approve the protected \*\*npm\*\* deployment/u);
  f.complete(2, "success");
  f.setRun(3, "node-github-release", {
    head_sha: automationSha,
    conclusion: "success",
  });
  assert.equal((await f.update(3)).action, "updated");
  assert.match(f.body(), /## Automated release complete/u);
  assert.equal(f.comments.length, 1);
  const completed = f.body();
  assert.equal((await f.update(1)).action, "ignored");
  f.setRun(4, "node-ci", { head_sha: fix, conclusion: "success" });
  assert.equal((await f.update(4)).action, "ignored");
  assert.equal(f.body(), completed);
});

test("backfills a saved progress comment after GitHub deletes workflow runs", async () => {
  const f = fixture();
  f.comments.push({
    id: 101,
    user: bot,
    body: `${marker}\n<!-- release-progress-runs: {"node-ci":1,"node-release":2,"node-github-release":3} -->`,
  });
  f.setRun(1, "node-ci", { conclusion: "success" });
  const missing = Object.assign(new Error("deleted"), { status: 404 });
  f.responses["actions/runs/2"] = missing;
  f.responses["actions/runs/3"] = missing;
  f.setRun(4, "node-github-release");
  assert.equal((await f.update(4)).action, "updated");
  assert.match(f.body(), /Post-merge CI \| Passed/u);
  assert.match(f.body(), /npm deployment \| Not recorded/u);
  assert.match(f.body(), /Final release status \| Running/u);

  // The next refresh should use only the surviving IDs in the saved comment.
  delete f.responses["actions/runs/2"];
  delete f.responses["actions/runs/3"];
  assert.equal((await f.update(4)).action, "unchanged");

  f.responses["actions/runs/1"] = missing;
  f.setRun(5, "node-release");
  await f.update(5);
  assert.match(f.body(), /Post-merge CI \| Not recorded/u);
  assert.match(f.body(), /Final release status \| Running/u);
});

test("surfaces other errors loading saved runs and any missing incoming run", async () => {
  const f = fixture();
  f.setRun(1, "node-ci");
  await f.update(1);
  f.setRun(2, "node-release");
  for (const status of [403, 500]) {
    const error = Object.assign(new Error("GitHub request failed"), { status });
    f.responses["actions/runs/1"] = error;
    await assert.rejects(f.update(2), error);
  }
  const missing = Object.assign(new Error("deleted"), { status: 404 });
  f.responses["actions/runs/1"] = missing;
  await assert.rejects(f.update(1), missing);
  await assert.rejects(f.watch(1), missing);
  assert.equal(f.writes.length, 1);
});

test("a workflow outcome remains visible with no jobs or only skipped jobs", async () => {
  const f = fixture();
  f.setRun(1, "node-release");
  await f.watch(1, () => f.complete(1, "startup_failure"));
  assert.equal(f.writes.length, 2);
  await f.update(1);
  f.setRun(2, "node-github-release", { conclusion: "timed_out" });
  f.jobs(2, [job("release status", "skipped")]);
  await f.update(2);
  assert.match(f.body(), /npm release status \| startup_failure/u);
  assert.match(f.body(), /Final release status \| Timed out/u);
  assert.doesNotMatch(f.body(), /Automated release complete/u);
});

test("reports cancelled verification shards even when the overall run fails", async () => {
  const f = fixture();
  f.setRun(2, "node-release", { conclusion: "failure" });
  f.jobs(2, [
    job("verify"),
    job("release tests / 2", "cancelled"),
    job("Publish npm and container images", "skipped"),
    job("Verify existing npm release", "skipped"),
  ]);
  await f.update(2);
  assert.match(f.body(), /Release verification \| Cancelled/u);
  assert.match(f.body(), /npm deployment \| Skipped/u);
  assert.match(f.body(), /npm release status \| Failed/u);
});

test("the handoff reports its own outcome after successful npm publication", async () => {
  for (const [conclusion, expected] of [
    ["failure", /Start GitHub publication \| Failed/u],
    ["cancelled", /Start GitHub publication \| Cancelled/u],
  ]) {
    const f = fixture();
    f.setRun(2, "node-release", { conclusion: "failure" });
    f.jobs(2, [job("publish"), job("dispatch GitHub release", conclusion)]);
    await f.update(2);
    assert.match(f.body(), /Protected npm publication \| Passed/u);
    assert.match(f.body(), expected);
    assert.doesNotMatch(f.body(), /## Automated release complete/u);
  }
});

test("resolves publication to the annotated tag and the matching bump", async () => {
  const f = fixture();
  f.responses[tagPath] = { object: { type: "tag", sha: "tag-object" } };
  f.responses["git/tags/tag-object"] = { object: { sha } };
  f.responses[pullsPath(sha)] = [
    { ...pull, number: 43, title: "release: 99.1.1" },
    pull,
  ];
  f.setRun(3, "node-github-release", {
    head_sha: automationSha,
    conclusion: "success",
  });
  f.jobs(3, [job("verify matching Action"), job("publish matching Action")]);
  assert.equal((await f.update(3)).pull, 42);
  assert.match(f.body(), /## Automated release complete/u);
  assert.match(f.body(), /Post-merge CI \| Not recorded/u);
  assert.match(f.body(), /Release verification \| Not recorded/u);
  assert.match(f.body(), /npm release status \| Not recorded/u);
  assert.match(f.body(), /GitHub Action \| Passed/u);
});

test("shows partial publication failures and installation failures beyond the first page", async () => {
  const f = fixture();
  f.setRun(3, "node-github-release", { conclusion: "failure" });
  f.responses[jobsPath(3, 1)] = {
    total_count: 101,
    jobs: [
      job("publish verified GitHub release"),
      job("publish matching Action", "skipped"),
      ...Array.from({ length: 98 }, (_, i) =>
        job(`verify published installation / ${i}`),
      ),
    ],
  };
  f.responses[jobsPath(3, 2)] = {
    total_count: 101,
    jobs: [job("verify published installation / windows", "failure")],
  };
  await f.update(3);
  assert.match(f.body(), /Public npm package and provenance \| Passed/u);
  assert.match(f.body(), /Published installation checks \| Failed/u);
  assert.match(f.body(), /GitHub Action \| Skipped/u);
  assert.doesNotMatch(f.body(), /## Automated release complete/u);
});

test("late events cannot replace a newer run and reruns refresh the latest attempt", async () => {
  const f = fixture();
  f.setRun(1, "node-ci", { conclusion: "failure" });
  f.setRun(2, "node-ci", { conclusion: "success" });
  await f.update(2);
  await f.update(1);
  assert.match(f.body(), /Post-merge CI \| Passed/u);
  assert.match(f.body(), /"node-ci":2/u);
  f.setRun(2, "node-ci");
  await f.update(2);
  assert.match(f.body(), /Post-merge CI \| Running/u);
});

test("rejects workflow lookalikes and publication runs outside main or stable tags", async () => {
  for (const input of [
    run(1, "node-ci", { event: "pull_request" }),
    run(1, "node-ci", { head_branch: "feature" }),
    run(1, "node-ci", { path: ".github/workflows/unrelated.yml@main" }),
    run(2, "node-release", {
      path: ".github/workflows/node-release.yml.bak@npm-v99.1.2",
    }),
    run(3, "node-github-release", {
      path: "elsewhere/node-github-release.yml@main",
    }),
    run(2, "node-release", { event: "pull_request" }),
    run(2, "node-release", { head_branch: "main" }),
    run(3, "node-github-release", { head_branch: "feature" }),
    run(3, "node-github-release", { display_title: "Publish arbitrary-ref" }),
  ]) {
    const f = fixture();
    f.responses[`actions/runs/${input.id}`] = input;
    assert.equal((await f.update(input.id)).action, "ignored");
    await f.watch(input.id);
    assert.equal(f.writes.length, 0);
  }
});

test("the reporter emits the PR number that enables the workflow observer", (t) => {
  const root = mkdtempSync(join(tmpdir(), "release-progress-cli-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const output = join(root, "outputs");
  writeFileSync(output, "");
  const preload = join(root, "responses.mjs");
  const f = fixture();
  f.setRun(17, "node-release", { conclusion: "success" });
  const dispatch = "actions/workflows/release-progress.yml/dispatches";
  writeFileSync(
    preload,
    `
const responses = ${JSON.stringify(f.responses)};
globalThis.fetch = async (url, { method, body }) => {
  const prefix = "https://api.github.com/repos/fixture/release/";
  if (!url.startsWith(prefix)) throw new Error("Unexpected URL: " + url);
  const path = url.slice(prefix.length);
  if (method === "POST") {
    console.log(JSON.stringify({ path, body: JSON.parse(body) }));
    return Response.json({});
  }
  const data = responses[path] ?? responses[path.replace(/&page=1$/, "")];
  if (method !== "GET" || !data) throw new Error("Unexpected request: " + url);
  return Response.json(data);
};
`,
  );
  const execute = (watch) =>
    execFileSync(
      process.execPath,
      [
        "--import",
        pathToFileURL(preload).href,
        join(import.meta.dirname, "release-progress.mjs"),
      ],
      {
        cwd: root,
        encoding: "utf8",
        env: {
          ...process.env,
          GITHUB_REPOSITORY: "fixture/release",
          GITHUB_OUTPUT: output,
          RELEASE_PROGRESS_WATCH: watch,
          RELEASE_RUN_ID: "17",
          GH_TOKEN: "fixture",
        },
      },
    );
  const [comment, result] = execute()
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(comment.path, commentPath);
  assert.ok(comment.body.body.startsWith(marker));
  assert.deepEqual(result, { action: "created", pull: 42 });
  assert.equal(readFileSync(output, "utf8"), "pull=42\n");
  assert.deepEqual(JSON.parse(execute("true")), {
    path: dispatch,
    body: { ref: "main", inputs: { "run-id": "17" } },
  });
});
