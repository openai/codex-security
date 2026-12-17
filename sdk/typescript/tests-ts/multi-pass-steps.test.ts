import { afterEach, expect, test } from "bun:test";
import { existsSync, realpathSync } from "node:fs";
import { readFile, rm, stat, writeFile } from "node:fs/promises";
import { join, sep } from "node:path";
import { flow } from "../src/multi-pass/prompts.js";
import { main } from "../src/cli.js";
import { git, initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { remediationInput } from "./support/hosted-remediation.mjs";
import { PatchScript } from "./support/multi-pass.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("repair steps ");
afterEach(fixtures.cleanup);

function judgeContext(request: { prompt: string }) {
  return JSON.parse(
    request.prompt.split("Execution context (data):\n").at(-1)!,
  );
}

async function fixture(candidates?: number, maxRounds = 1) {
  const root = await fixtures.temporaryDirectory();
  const repository = join(root, "repo");
  initGitFixture(repository, { value: "base\n" });
  const state = join(root, "state");
  const revision = git(repository, "rev-parse", "HEAD");
  const input = join(root, "input.json");
  await writeFile(
    input,
    JSON.stringify({
      ...remediationInput({ repository, revision }),
      mode: "multi-pass",
      candidates,
      maxRounds,
    }),
  );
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
  async function submit(value: unknown) {
    const result = join(root, "result.json");
    await writeFile(result, JSON.stringify(value));
    return cli("submit", "--result", result);
  }
  async function dispatch() {
    const { requests } = await cli("next");
    for (const request of requests.reverse()) {
      if (request.role === "judge")
        throw new Error("Expected a solver or reviewer");
      expect(request.prompt).toContain(
        flow.prompts[request.role as keyof typeof flow.prompts],
      );
      const finalResponse = JSON.stringify(await script.run(request, () => {}));
      await submit({ requestId: request.requestId, finalResponse });
    }
  }
  async function judge() {
    await dispatch();
    await dispatch();
    const [request] = (await cli("next")).requests;
    const context = judgeContext(request);
    expect(request.prompt).toContain(flow.prompts.judge);
    expect(context.scoring_rubric).toBe(flow.scoringRubric);
    expect(context.selection_threshold).toBe(flow.acceptThreshold);
    await script.run(request, () => {});
    const ids = Object.keys(context.candidates);
    return {
      request,
      context,
      ids,
      decision(score = 9) {
        return {
          requestId: request.requestId,
          finalResponse: JSON.stringify({
            ratings: Object.fromEntries(
              ids.map((id, i) => [
                id,
                { score: i === 0 ? score : 4, feedback: "Inspected." },
              ]),
            ),
            selected_patch_id: score >= 7 ? ids[0] : null,
            justification: "Reviewed proposals.",
          }),
        };
      },
    };
  }
  return { cli, judge, submit, dispatch, script, repository };
}

test("resume parallel roles out of order, verify all trees and export without applying", async () => {
  const { cli, judge, submit, repository } = await fixture(2);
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
  const { request, ids, context, decision } = await judge();
  expect(ids).toHaveLength(2);
  const trees = Object.fromEntries(
    ids.map((id) => {
      const candidate = context.candidates[id];
      expect(candidate).not.toHaveProperty("verification");
      return [id, git(candidate.repository_root, "write-tree")];
    }),
  );
  const file = context.candidates[ids[1]!].patch_path;
  const original = await readFile(file);
  await writeFile(file, "tamper");
  await expect(submit(decision())).rejects.toThrow(/patch file changed/);
  expect((await cli("next")).requests).toEqual([request]);
  await writeFile(file, original);
  await expect(submit({ ...decision(), commands: [] })).rejects.toThrow();
  await submit(decision());
  await expect(submit(decision())).rejects.toThrow(/No pending/);
  expect(existsSync(request.workspace)).toBe(false);
  const outcome = await cli("finalize");
  expect(await cli("finalize")).toEqual(outcome);
  expect(outcome.executions).toHaveLength(9);
  expect(outcome.evidence[0].cli_tree_checks).toBe(2);
  expect(outcome.evidence[0].aggregator_container_calls).toBeUndefined();
  expect(outcome.trees).toEqual(trees);
  expect(git(repository, "status", "--porcelain")).toBe("");
});

test("resume a correction and a reassessment without trusting changed workspaces", async () => {
  async function identity(directory: string) {
    const { dev, ino } = await stat(directory, { bigint: true });
    return { dev, ino };
  }
  function checkReviewGit(repo: string, workspace: string) {
    // The role can only mount its workspace. Keep the private index outside
    // the old solver's repo and bind it to the current path after each move.
    const root = realpathSync(repo);
    const metadata = realpathSync(git(repo, "rev-parse", "--absolute-git-dir"));
    expect(metadata).toStartWith(realpathSync(workspace) + sep);
    expect(metadata).not.toStartWith(root + sep);
    expect(realpathSync(git(repo, "rev-parse", "--show-toplevel"))).toBe(root);
  }
  const { cli, submit, dispatch, script, judge } = await fixture(undefined, 2);
  const [solver] = (await cli("next")).requests;
  const original = await identity(solver.directory);
  await submit({
    requestId: solver.requestId,
    finalResponse: JSON.stringify({
      summary: "Empty",
      outcome: "patch",
      pr_desc_md: null,
      checks: [],
      limitations: [],
    }),
  });
  const [retry] = (await cli("next")).requests;
  expect(retry.requestId).not.toBe(solver.requestId);
  expect(retry.directory).toBe(solver.directory);
  expect(retry.prompt).toContain("deliverable_correction");
  await dispatch();
  const { requests } = await cli("next");
  expect(requests).toHaveLength(3);
  for (const request of requests) {
    expect(request.sandbox).toBe("read-only");
    expect(request.directory).toStartWith(request.workspace + sep);
    expect(await identity(request.directory)).toEqual(original);
  }
  const [review] = requests;
  checkReviewGit(review.directory, review.workspace);
  const finalResponse = JSON.stringify(await script.run(review, () => {}));
  const path = join(review.directory, "value");
  const bytes = await readFile(path);
  await writeFile(path, "changed\n");
  await expect(
    submit({ requestId: review.requestId, finalResponse }),
  ).rejects.toThrow(/Working files differ/);
  await writeFile(path, bytes);
  await dispatch();
  const [first] = (await cli("next")).requests;
  const context = judgeContext(first);
  const baseline = await identity(context.repository_root);
  const id = Object.keys(context.candidates)[0]!;
  const repo = context.candidates[id].repository_root;
  expect(repo).toStartWith(first.workspace + sep);
  checkReviewGit(repo, first.workspace);
  expect(await identity(repo)).toEqual(original);
  const response = {
    ratings: { [id]: { score: 8, feedback: "Review again." } },
    selected_patch_id: id,
    justification: "One candidate.",
  };
  await submit({
    requestId: first.requestId,
    finalResponse: JSON.stringify(response),
  });
  const second = await judge();
  expect(await identity(second.context.repository_root)).toEqual(baseline);
  await submit(second.decision(7));
  const [reassess] = (await cli("next")).requests;
  expect(reassess.role).toBe("judge");
  expect(reassess.requestId).not.toBe(first.requestId);
  expect(await identity(judgeContext(reassess).repository_root)).toEqual(
    baseline,
  );
  await submit({
    requestId: reassess.requestId,
    finalResponse: JSON.stringify(response),
  });
  expect((await cli("finalize")).accepted_round).toBe(1);
});

test("rebuild a damaged solver checkout from the captured patch before review", async () => {
  const { cli, dispatch } = await fixture();
  const [solver] = (await cli("next")).requests;
  await dispatch();
  await writeFile(join(solver.directory, "value"), "late solver edit\n");
  await writeFile(join(solver.directory, ".git/index"), "corrupt", {
    flag: "r+",
  });

  const { requests } = await cli("next");
  expect(requests).toHaveLength(3);
  for (const { directory } of requests) {
    expect(await readFile(join(directory, "value"), "utf8")).toBe("fix 1\n");
    expect(git(directory, "show", ":value")).toBe("fix 1");
  }
});

test("a missing completed workspace is disposable, a pending workspace is required", async () => {
  const { cli, dispatch } = await fixture();
  const [solver] = (await cli("next")).requests;
  await dispatch();
  await rm(solver.workspace, { recursive: true });
  const [review] = (await cli("next")).requests;
  expect(git(review.directory, "show", ":value")).toBe("fix 1");
  await rm(review.workspace, { recursive: true });
  await expect(cli("next")).rejects.toThrow("Invalid repair workspace");
});

test("a changed pin blocks both replay and submission", async () => {
  const { cli, repository, submit } = await fixture();
  const [solver] = (await cli("next")).requests;
  git(repository, "commit", "--allow-empty", "-qm", "new revision");
  await expect(cli("next")).rejects.toThrow(/pinned Git checkout/);
  await expect(
    submit({
      requestId: solver.requestId,
      finalResponse: "{}",
    }),
  ).rejects.toThrow(/pinned Git checkout/);
});

test("a rejected repair exports evidence without a winner", async () => {
  const { cli, judge, submit, repository } = await fixture();
  const { decision } = await judge();
  expect(await submit(decision(5))).toMatchObject({ status: "ready" });
  expect(await cli("next")).toMatchObject({ status: "ready", requests: [] });
  const outcome = await cli("finalize");
  expect(outcome).toMatchObject({
    status: "failed",
    reason: "Reviewed proposals.",
  });
  expect(outcome).not.toHaveProperty("candidate");
  expect(outcome.evidence[0].attempts[0].rating.score).toBe(5);
  expect(git(repository, "status", "--porcelain")).toBe("");
});
