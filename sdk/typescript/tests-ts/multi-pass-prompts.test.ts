import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { flow } from "../src/multi-pass/prompts.js";

function asset(name: string) {
  return readFileSync(
    new URL("../multi-pass/" + name, import.meta.url),
    "utf8",
  ).trim();
}

test("the flow preserves reviewer order and limits history to the solver and judge", () => {
  const { reviewers } = parse(asset("flows/latest.yaml"));
  expect(flow.reviewers).toEqual(reviewers.map(({ id }: { id: string }) => id));
  const history = asset("prompt/runtime/history.txt");
  const reviewer = asset("prompt/runtime/reviewer.txt");
  const evidence = asset("prompt/runtime/evidence.txt");
  for (const role of flow.reviewers) {
    expect(flow.prompts[role]).toContain(reviewer);
    expect(flow.prompts[role]).not.toContain(history);
  }
  for (const role of ["solver", "judge"] as const) {
    expect(flow.prompts[role]).toContain(asset(`prompt/runtime/${role}.txt`));
    expect(flow.prompts[role]).toContain(history);
  }
  for (const prompt of Object.values(flow.prompts))
    expect(prompt).toContain(evidence);
});

test("the judge handles existing-fix evidence only when the initial solvers supply it", () => {
  expect(flow.prompts.judge).toContain(
    "If the first round includes nothing-to-patch judgments",
  );
  expect(flow.prompts.judge).not.toContain("inputs_directory");
  expect(flow.prompts.judge).not.toContain("nothing_to_patch");
  expect(flow.noPatch.judge).toContain("Set nothing_to_patch");
  expect(flow.noPatch.solver).toContain("already_fixed");
  expect(flow.prompts.solver).not.toContain("already_fixed");
  expect(flow.prompts.solver).toContain("pr_desc_md");
  expect(flow.prompts.solver).not.toContain("supplied output path");
});
