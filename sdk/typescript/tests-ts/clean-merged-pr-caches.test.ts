import { expect, test } from "bun:test";
import { runWorkflowScript } from "./support/workflow-script.js";
import { workflow } from "./support/workflow.js";

test("cache cleanup only deletes the merge ref of a PR merged at the pushed main commit", () => {
  const cleanup = workflow("clean-merged-pr-caches");
  expect(cleanup.on).toEqual({ push: { branches: ["main"] } });
  const repo = { full_name: "example/project" };
  const base = { ref: "main", repo };
  const sha = "a".repeat(40);
  const pr = { base, merge_commit_sha: sha, merged_at: "2026-01-01" };
  const mock = `gh() {
    if [[ $1 != api ]]; then echo "$*"; return; fi
    [[ "$*" == *"X-GitHub-Api-Version: 2022-11-28"* ]] && echo "$PULLS"
  }`;
  const script = cleanup.jobs["clean"]!.steps![0]!.run;
  const result = runWorkflowScript(process.cwd(), `${mock}\n${script}`, {
    GITHUB_REPOSITORY: repo.full_name,
    GITHUB_SHA: sha,
    PULLS: JSON.stringify([
      { ...pr, number: 1, merged_at: null },
      { ...pr, number: 2, merge_commit_sha: "b".repeat(40) },
      { ...pr, number: 3, base: { repo, ref: "other" } },
      { ...pr, number: 4, base: { ...base, repo: { full_name: "a/b" } } },
      { ...pr, number: 42 },
    ]),
  });
  expect(result.status, result.stderr).toBe(0);
  expect(result.stdout.trim()).toBe(
    "cache delete --all --ref refs/pull/42/merge --succeed-on-no-caches --repo example/project",
  );
});
