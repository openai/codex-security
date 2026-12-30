import { expect, test } from "bun:test";
import { workflow } from "./support/workflow.js";

const ci = workflow("node-ci");

test("shares one container matrix in automatic CI", () => {
  const container = workflow("container-ci");
  const validation = workflow("container-validate");
  expect(Object.keys(container.on)).toEqual(["workflow_dispatch"]);
  expect(
    Object.values(ci.jobs).filter((job) =>
      job.uses?.startsWith("./.github/workflows/container-"),
    ),
  ).toEqual([ci.jobs["container-validate"]!]);
  expect(ci.jobs["container-validate"]).toMatchObject({
    needs: ["classify-changes", "static-checks"],
    if: "fromJSON(needs.classify-changes.outputs.required).container-validate",
    uses: "./.github/workflows/container-validate.yml",
  });
  expect(container.jobs["container"]).toMatchObject({
    uses: "./.github/workflows/container-validate.yml",
  });
  expect(validation.jobs["validate"]?.strategy?.matrix).toMatchObject({
    include: [{ architecture: "amd64" }, { architecture: "arm64" }],
  });
});

test("keeps container validation available to forks and publication upstream-only", () => {
  const container = workflow("container-ci");
  const validation = workflow("container-validate");
  const release = workflow("container-publish");
  expect(container.jobs["container"]).not.toHaveProperty("if");
  expect(validation.jobs["validate"]).not.toHaveProperty("if");
  expect(Object.keys(release.on)).toEqual(["workflow_call"]);
  expect(release.jobs["source"]?.if).toBe(
    "github.workflow_ref == 'openai/codex-security/.github/workflows/node-github-release.yml@refs/heads/main'",
  );
  expect(release.jobs["preflight"]?.needs).toContain("source");
  expect(release.jobs["manifest"]?.needs).toContain("preflight");
});
