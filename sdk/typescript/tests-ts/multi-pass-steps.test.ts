import { afterEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { writeCompactJson } from "./support/json.js";
import {
  mkdir,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join, sep } from "node:path";
import { flow } from "../src/multi-pass/prompts.js";
import { runPatchStep } from "../src/multi-pass/steps.js";
import { main } from "../src/cli.js";
import { git, initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { remediationInput } from "./support/hosted-remediation.mjs";
import {
  addSubmodule,
  otherOwnerGit,
  PatchScript,
  patchContext,
} from "./support/multi-pass.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "patch steps ");

async function fixture({
  files = { value: "base\n" },
  prepare,
  ...settings
}: {
  prepare?: (repository: string) => Promise<void>;
  files?: Record<string, string>;
  candidates?: number;
  maxRounds?: number;
  finding?: { id: string; context: string };
} = {}) {
  const root = await temporaryDirectory();
  const repository = join(root, "repo");
  initGitFixture(repository, files);
  await prepare?.(repository);
  const state = join(root, "state");
  const revision = git(repository, "rev-parse", "HEAD");
  const input = join(root, "input.json");
  await writeCompactJson(input, {
    ...remediationInput({ repository, revision }),
    mode: "multi-pass",
    maxRounds: 1,
    ...settings,
  });
  async function cli(action: string, ...args: string[]) {
    const { runCli, stdout, stderr } = createCliTest(main);
    const code = await runCli(
      ["patch", "run", action, "--state", state, ...args],
      undefined,
    );
    if (code) throw new Error(stderr.text() + stdout.text());
    return JSON.parse(stdout.text());
  }
  await cli("init", "--input", input);
  const script = new PatchScript();
  function respond(request: Parameters<PatchScript["run"]>[0], score?: number) {
    if (score !== undefined) script.scores.push(score);
    return script.run(request, () => {});
  }
  const next = async () => (await cli("next")).requests;
  async function submit(
    { requestId }: { requestId: string },
    answer: unknown,
    extra?: object,
  ) {
    const result = join(root, "result.json");
    await writeCompactJson(result, {
      requestId,
      finalResponse: JSON.stringify(answer),
      ...extra,
    });
    return cli("submit", "--result", result);
  }
  async function dispatch() {
    for (const request of (await next()).reverse()) {
      expect(request.role).not.toBe("judge");
      expect(request.prompt).toContain(
        flow.prompts[request.role as keyof typeof flow.prompts],
      );
      await submit(request, await respond(request));
    }
  }
  async function judge(score = 9) {
    await dispatch();
    await dispatch();
    const [request] = await next();
    const context = patchContext(request);
    expect(request.prompt).toContain(flow.prompts.judge);
    expect(context.scoring_rubric).toBe(flow.scoringRubric);
    expect(context.selection_threshold).toBe(flow.acceptThreshold);
    const decision = await respond(request, score);
    if (!("justification" in decision)) throw new Error("Expected a judgment.");
    return { request, context, decision };
  }
  return { root, repository, cli, next, submit, respond, dispatch, judge };
}

test("resume parallel roles out of order, verify all trees and export without applying", async () => {
  const { cli, judge, submit, repository, root } = await fixture({
    candidates: 2,
  });
  const start = await cli("next");
  expect(start.requests).toHaveLength(2);
  expect(start.model).toBe("fixture-model");
  expect(start.reasoningEffort).toBe("high");
  for (const request of start.requests) {
    expect(request.sandbox).toBe("workspace-write");
    expect(request.prompt).toContain(
      "Preserve the shared authorization helper.",
    );
    expect(request.prompt).toContain("Run the focused authorization checks.");
  }
  expect(await cli("next")).toEqual(start);
  await expect(cli("finalize")).rejects.toThrow(/awaiting/);
  const { request, context, decision } = await judge();
  const ids = Object.keys(context.candidates);
  expect(ids).toHaveLength(2);
  const trees = Object.fromEntries(
    ids.map((id) => {
      const candidate = context.candidates[id];
      expect(candidate).not.toHaveProperty("verification");
      return [id, git(candidate.repository_root, "write-tree")];
    }),
  );
  const { repository_root: second, patch_path: file } =
    context.candidates[ids[1]!];
  const state = join(root, "state", "run.json");
  const saved = await readFile(state, "utf8");
  const changed = JSON.parse(saved);
  changed.entries[ids[1]!].patch_path = context.candidates[ids[0]!].patch_path;
  await writeCompactJson(state, changed);
  await expect(cli("next")).rejects.toThrow(/Invalid patch workspace/);
  await writeFile(state, saved);
  await rename(second, second + "-saved");
  await mkdir(second);
  await expect(cli("next")).rejects.toThrow(/Invalid patch workspace/);
  await rm(second, { recursive: true });
  await rename(second + "-saved", second);
  expect((await cli("next")).requests).toEqual([request]);
  const original = await readFile(file);
  await writeFile(file, "tamper");
  await expect(submit(request, decision)).rejects.toThrow(/patch file changed/);
  expect((await cli("next")).requests).toEqual([request]);
  await writeFile(file, original);
  await expect(submit(request, decision, { commands: [] })).rejects.toThrow();
  await submit(request, decision);
  await expect(submit(request, decision)).rejects.toThrow(/No pending/);
  expect(existsSync(request.workspace)).toBe(false);
  const outcome = await cli("finalize");
  expect(await cli("finalize")).toEqual(outcome);
  expect(outcome.executions).toHaveLength(9);
  expect(outcome.evidence[0].cli_tree_checks).toBe(2);
  expect(outcome.evidence[0].aggregator_container_calls).toBeUndefined();
  expect(outcome.trees).toEqual(trees);
  expect(git(repository, "status", "--porcelain")).toBe("");
});

test.skipIf(process.platform === "win32")(
  "a patch run starts in a checkout of another account that safe.directory trusts",
  async () => {
    const { root, repository } = await fixture();
    await otherOwnerGit(root, repository);
    const config = join(root, "gitconfig");
    const init = (name: string) =>
      runPatchStep(
        join(root, name),
        { action: "init", input: join(root, "input.json") },
        new AbortController().signal,
        {
          ...process.env,
          PATH: root + delimiter + process.env["PATH"],
          GIT_CONFIG_GLOBAL: config,
        },
      );
    await writeFile(config, "");
    await expect(init("refused")).rejects.toThrow("dubious ownership");
    git(root, "config", "--file", config, "safe.directory", repository);
    expect(await init("trusted")).toMatchObject({ status: "initialized" });
  },
);

test("resume a correction and a reassessment without trusting changed workspaces", async () => {
  async function identity(directory: string) {
    const { dev, ino } = await stat(directory, { bigint: true });
    return { dev, ino };
  }
  const { cli, next, submit, dispatch, respond, judge } = await fixture({
    maxRounds: 2,
  });
  const [solver] = await next();
  const original = await identity(solver.directory);
  const emptyPatch = {
    summary: "Empty",
    outcome: "patch",
    pr_desc_md: null,
    checks: [],
    limitations: [],
  };
  await submit(solver, emptyPatch);
  const [retry] = await next();
  expect(retry.requestId).not.toBe(solver.requestId);
  expect(retry.directory).toBe(solver.directory);
  expect(retry.prompt).toContain("deliverable_correction");
  await expect(submit(solver, emptyPatch)).rejects.toThrow(/No pending/);
  expect(await next()).toEqual([retry]);
  await dispatch();
  const requests = await next();
  expect(requests).toHaveLength(3);
  for (const request of requests) {
    expect(request.sandbox).toBe("read-only");
    expect(request.directory).toStartWith(request.workspace + sep);
    expect(await identity(request.directory)).toEqual(original);
  }
  const [review] = requests;
  const answer = await respond(review);
  const path = join(review.directory, "value");
  const bytes = await readFile(path);
  await writeFile(path, "changed\n");
  await expect(submit(review, answer)).rejects.toThrow(/Working files differ/);
  await writeFile(path, bytes);
  await dispatch();
  const [first] = await next();
  const context = patchContext(first);
  const baseline = await identity(context.repository_root);
  const id = Object.keys(context.candidates)[0]!;
  const repo = context.candidates[id].repository_root;
  expect(repo).toStartWith(first.workspace + sep);
  expect(await identity(repo)).toEqual(original);
  const response = await respond(first, 8);
  await submit(first, response);
  const second = await judge(7);
  expect(await identity(second.context.repository_root)).toEqual(baseline);
  await submit(second.request, second.decision);
  const [reassess] = await next();
  expect(reassess.role).toBe("judge");
  expect(reassess.requestId).not.toBe(first.requestId);
  expect(await identity(patchContext(reassess).repository_root)).toEqual(
    baseline,
  );
  await submit(reassess, response);
  expect((await cli("finalize")).accepted_round).toBe(1);
});

test("rebuild a damaged solver checkout from the captured patch before review", async () => {
  const { next, dispatch } = await fixture();
  const [solver] = await next();
  await dispatch();
  await writeFile(join(solver.directory, "value"), "late solver edit\n");
  await writeFile(join(solver.directory, ".git/index"), "corrupt", {
    flag: "r+",
  });

  const requests = await next();
  expect(requests).toHaveLength(3);
  for (const { directory } of requests) {
    expect(await readFile(join(directory, "value"), "utf8")).toBe("fix 1\n");
    expect(git(directory, "show", ":value")).toBe("fix 1");
  }
});

test("a missing completed workspace is disposable, a pending workspace is required", async () => {
  const { cli, next, dispatch } = await fixture();
  const [solver] = await next();
  await dispatch();
  await rm(solver.workspace, { recursive: true });
  const [review] = await next();
  expect(git(review.directory, "show", ":value")).toBe("fix 1");
  await rm(review.workspace, { recursive: true });
  await expect(cli("next")).rejects.toThrow("Invalid patch workspace");
});

test("exported patches exclude local files hidden by a submodule ignore rule", async () => {
  const run = (dirty: boolean) =>
    fixture({
      async prepare(repository) {
        await addSubmodule(repository);
        if (dirty)
          await writeFile(join(repository, "dependency", "override"), "deny");
        expect(git(repository, "status", "--porcelain")).toBe("");
      },
    });

  await expect(run(true)).rejects.toThrow(/submodule/i);
  const { cli, judge, submit, repository } = await run(false);
  const { request, decision } = await judge();
  await submit(request, decision);
  const dependency = join(repository, "dependency");
  // Same files and fingerprint, but a different commit from the pinned gitlink.
  git(dependency, "commit", "--allow-empty", "-qm", "moved");
  await expect(cli("finalize")).rejects.toThrow(/submodule/i);
  git(dependency, "checkout", "--detach", "HEAD^");
  expect(await cli("finalize")).toMatchObject({ status: "accepted" });
});

test("a changed pin blocks both replay and submission", async () => {
  const { cli, next, repository, submit } = await fixture();
  const [solver] = await next();
  git(repository, "commit", "--allow-empty", "-qm", "new revision");
  await expect(cli("next")).rejects.toThrow(/pinned Git checkout/);
  await expect(submit(solver, {})).rejects.toThrow(/pinned Git checkout/);
});

const node = Bun.which("node")!;

// Exercise the sample's SQLite route in process, without starting a server.
const probe = `
import assert from "node:assert/strict";
import { createDatabase } from "./app/data.mts";
import { routeRequest } from "./app/server.mts";
const db = createDatabase();
function get(token, region) {
  const path = "/api/reports/orders?" + new URLSearchParams({region});
  const [status, body] = routeRequest(path, "Bearer " + token, db);
  return [status, (body.orders ?? []).map(row => row.id)];
}
assert.deepEqual(get("demo-acme", "west"), [200, ["A-101"]]);
assert.deepEqual(get("demo-beacon", "east"), [200, ["B-202"]]);
assert.deepEqual(get("invalid", "west"), [401, []]);
const input = "absent' OR tenant_id='beacon' --";
assert.deepEqual(get("demo-acme", input),
  [200, process.argv[1] === "baseline" ? ["B-201", "B-202"] : []]);
if (process.argv[1] !== "baseline") {
  db.prepare("UPDATE orders SET region=? WHERE id IN ('A-101','B-201')").run(input);
  assert.deepEqual(get("demo-acme", input), [200, ["A-101"]]);
  assert.deepEqual(get("demo-beacon", input), [200, ["B-201"]]);
}
db.close();
console.log("Region and tenant isolation controls passed");
`;

test("the hosted SW-002 patch reproduces the tested tree even with a score of 0/10", async () => {
  const app = new URL(
    "../../../examples/security-workflow-sample/app/",
    import.meta.url,
  );
  const { root, repository, cli, next, submit, respond } = await fixture({
    finding: {
      id: "SW-002",
      context: "Region interpolation exposes other tenants' orders.",
    },
    files: Object.fromEntries(
      ["data", "reports", "server"].map((name) => [
        `app/${name}.mts`,
        readFileSync(new URL(`${name}.mts`, app), "utf8"),
      ]),
    ),
  });
  const args = [
    "--experimental-strip-types",
    "--input-type=module",
    "-e",
    probe,
  ];
  execFileSync(node, [...args, "baseline"], { cwd: repository });

  const [solver] = await next();
  expect(solver.role).toBe("solver");
  const file = join(solver.directory, "app/reports.mts");
  const fix = (await readFile(file, "utf8"))
    .replace("region = '${region}'", "region = ?")
    .replace(".all(tenantId)", ".all(tenantId, region)");
  await writeFile(file, fix);
  await submit(solver, {
    outcome: "patch",
    pr_desc_md: "Bind the region.",
    summary: "Bind region",
    checks: [],
    limitations: [],
  });
  const reviews = await next();
  expect(reviews).toHaveLength(3);
  const behavior = reviews.find(
    (review: { role: string }) => review.role === "behavior",
  );
  const testedTree = git(behavior.directory, "write-tree");
  const evidence = execFileSync(node, args, {
    cwd: behavior.directory,
    encoding: "utf8",
  }).trim();
  expect(evidence).toBe("Region and tenant isolation controls passed");
  for (const review of reviews)
    await submit(review, {
      assessment_md:
        review === behavior ? evidence : "Both parameters are bound.",
    });

  const [judge] = await next();
  expect(judge.role).toBe("judge");
  const { candidates } = patchContext(judge);
  const id = Object.keys(candidates)[0]!;
  expect(candidates[id].reviews.behavior.assessment_md).toBe(evidence);
  expect(await submit(judge, await respond(judge, 0))).toMatchObject({
    status: "ready",
  });
  expect(await cli("next")).toMatchObject({ status: "ready", requests: [] });
  const outcome = await cli("finalize");
  expect(outcome).toMatchObject({
    status: "accepted",
    rating: { score: 0, feedback: "Reviewed the diff." },
    candidate: { patch_id: id },
  });
  expect(outcome.evidence[0].selected_patch_id).toBeNull();
  expect(await cli("finalize")).toEqual(outcome);
  expect(outcome.trees[id]).toBe(testedTree);
  expect(git(repository, "status", "--porcelain")).toBe("");
  const replay = join(root, "replay");
  git(
    root,
    "clone",
    "-q",
    "-c",
    "core.autocrlf=false",
    "--no-local",
    repository,
    replay,
  );
  const patch = join(root, "winner.diff");
  await writeFile(patch, outcome.candidate.output.patch);
  git(replay, "apply", "--index", patch);
  expect(git(replay, "write-tree")).toBe(testedTree);
  execFileSync(node, args, { cwd: replay });
});

test("resuming rejects changed workspaces, roles, permissions and duplicate IDs", async () => {
  const { root, next } = await fixture({ candidates: 2 });
  await next();
  const file = join(root, "state", "run.json");
  const saved = JSON.parse(await readFile(file, "utf8"));
  const first = saved.pending["solver-1"];
  const original = first.request;
  const duplicateId = saved.pending["solver-2"].request.requestId;
  const invalidRequest = /Invalid pending patch request/;
  for (const [change, error] of [
    [{ requestId: duplicateId }, invalidRequest],
    [{ workspace: root }, /Invalid patch workspace/],
    [{ sandbox: "read-only" }, invalidRequest],
    [{ role: "judge", sandbox: "read-only" }, invalidRequest],
  ] as const) {
    first.request = { ...original, ...change };
    await writeCompactJson(file, saved);
    await expect(next()).rejects.toThrow(error);
  }
});

test("a legacy controller checkpoint resumes inside a saved patch run", async () => {
  const { root, next } = await fixture({ candidates: 1 });
  const file = join(root, "state", "run.json");
  const run = JSON.parse(await readFile(file, "utf8"));
  run.controller = {
    version: 3,
    fingerprint: run.fingerprint,
    status: "running",
    rounds: [],
    output: null,
    accepted_round: null,
    error: null,
  };
  await writeCompactJson(file, run);
  const requests = await next();
  expect(requests).toHaveLength(1);
  expect(JSON.parse(await readFile(file, "utf8")).controller.version).toBe(4);
  expect(await next()).toEqual(requests);
});

test("resume rejects malformed saved runs and reuse of finished request IDs without rewriting state", async () => {
  const { root, next, respond, submit } = await fixture({ candidates: 2 });
  const [first, second] = await next();
  await submit(first, await respond(first));
  const file = join(root, "state", "run.json");
  const original = await readFile(file, "utf8");
  const saved = JSON.parse(original);
  const [finished] = saved.executions;
  const work = join(second.directory, "value");
  await writeFile(work, "in progress\n");
  for (const change of [
    { pending: { ["__proto__"]: Object.values(saved.pending)[0] } },
    { executions: [{ ...finished, requestId: second.requestId }] },
    { executions: [finished, finished] },
    { slots: { ...saved.slots, extra: saved.slots[1] } },
    { slots: { ...saved.slots, 3: { ...saved.slots[1], ino: "bad" } } },
    { slots: { ...saved.slots, 3: { ...saved.slots[1], location: ".." } } },
    { entries: { "0001": { tree: null } } },
    {
      entries: {
        "0001": {
          path: "stale",
          patch_path: "stale",
          tree: saved.slots[1].tree,
          inspection_command: "stale",
        },
      },
    },
    { trees: { "not-a-patch": saved.slots[1].tree } },
    { trees: { "0001": "bad" } },
  ]) {
    const bytes = JSON.stringify({ ...saved, ...change });
    await writeFile(file, bytes);
    await expect(next()).rejects.toThrow(
      /Invalid (saved patch run|pending patch request)/u,
    );
    expect(await readFile(file, "utf8")).toBe(bytes);
  }
  await writeFile(file, original);
  const resumed = await next();
  expect(resumed).toContainEqual(second);
  expect(resumed).not.toContainEqual(first);
  expect(await readFile(work, "utf8")).toBe("in progress\n");
});

test("next cannot redispatch a redirected workspace or a replacement checkout", async () => {
  const { next } = await fixture({ candidates: 1 });
  const [{ workspace, directory }] = await next();
  const moved = workspace + "-moved";
  await rename(workspace, moved);
  await symlink(moved, workspace, "junction");
  await expect(next()).rejects.toThrow(/Invalid patch workspace/);
  await unlink(workspace);
  await rename(moved, workspace);
  await rename(directory, directory + "-moved");
  await mkdir(join(directory, ".git"), { recursive: true });
  await expect(next()).rejects.toThrow(/Invalid patch workspace/);
});
