import { afterEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { git, initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { remediationInput } from "./support/hosted-remediation.mjs";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("SW-002 repair ");
afterEach(fixtures.cleanup);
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

test("a hosted reviewer exercises SW-002 and the exported patch reproduces the tested tree", async () => {
  const root = await fixtures.temporaryDirectory();
  const repository = join(root, "repo");
  const app = new URL(
    "../../../examples/security-workflow-sample/app/",
    import.meta.url,
  );
  initGitFixture(
    repository,
    Object.fromEntries(
      ["data", "reports", "server"].map((name) => [
        `app/${name}.mts`,
        readFileSync(new URL(`${name}.mts`, app), "utf8"),
      ]),
    ),
  );
  const revision = git(repository, "rev-parse", "HEAD");
  const args = [
    "--experimental-strip-types",
    "--input-type=module",
    "-e",
    probe,
  ];
  execFileSync(node, [...args, "baseline"], { cwd: repository });

  const input = join(root, "input.json");
  const result = join(root, "result.json");
  const state = join(root, "state");
  await writeFile(
    input,
    JSON.stringify({
      ...remediationInput({ repository, revision }),
      mode: "multi-pass",
      maxRounds: 1,
      finding: {
        id: "SW-002",
        context: "Region interpolation exposes other tenants' orders.",
      },
    }),
  );
  async function cli(action: string, ...argv: string[]) {
    const { runCli, stdout, stderr } = createCliTest(main);
    const code = await runCli(
      ["patch", "run", action, "--state", state, ...argv],
      undefined,
    );
    if (code) throw new Error(stderr.text() + stdout.text());
    return JSON.parse(stdout.text());
  }
  await cli("init", "--input", input);

  const next = async () => (await cli("next")).requests;
  async function submit(requestId: string, answer: unknown) {
    await writeFile(
      result,
      JSON.stringify({ requestId, finalResponse: JSON.stringify(answer) }),
    );
    await cli("submit", "--result", result);
  }
  function context(prompt: string) {
    return JSON.parse(prompt.split("Execution context (data):\n").at(-1)!);
  }
  const [solver] = await next();
  expect(solver.role).toBe("solver");
  const file = join(solver.directory, "app/reports.mts");
  const fix = (await readFile(file, "utf8"))
    .replace("region = '${region}'", "region = ?")
    .replace(".all(tenantId)", ".all(tenantId, region)");
  await writeFile(file, fix);
  await submit(solver.requestId, {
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
    await submit(review.requestId, {
      assessment_md:
        review === behavior ? evidence : "Both parameters are bound.",
    });

  const [judge] = await next();
  expect(judge.role).toBe("judge");
  const { candidates } = context(judge.prompt);
  const id = Object.keys(candidates)[0]!;
  expect(candidates[id].reviews.behavior.assessment_md).toBe(evidence);
  await submit(judge.requestId, {
    ratings: { [id]: { score: 9, feedback: "The route checks passed." } },
    selected_patch_id: id,
    justification: "Region filtering and tenant isolation hold.",
  });

  const outcome = await cli("finalize");
  expect(outcome.status).toBe("accepted");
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
