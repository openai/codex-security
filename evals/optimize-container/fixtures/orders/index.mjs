import assert from "node:assert/strict";
import { stat } from "node:fs/promises";
import { join } from "node:path";

export async function run(ctx) {
  const demo = join(ctx.repo, "sdk/typescript/bin/optimize-container/demo");
  const source = await ctx.build("original", demo);
  const app = await ctx.build("app", demo);
  const dev = await ctx.build("dev", demo);
  const rewrite = await ctx.build("rewrite", demo);
  const broken = await ctx.build("broken", demo);
  // Build only the demo's probe target with the independent evaluator script.
  const probe = await ctx.build("probe", import.meta.dirname, {
    dockerfile: join(demo, "Dockerfile"),
  });
  const report = await ctx.compare("orders", {
    source,
    probe,
    state: ["/data"],
    checks: ["order", "phase", "stateRead", "stateWrite"],
    candidates: [
      { app: rewrite, dev: rewrite },
      { app: broken, dev },
      { app, dev },
    ],
  });
  const [wrongGroup, lostState, winner] = report.candidates;
  assert.ifError(report.source.error);
  assert.equal(report.selected?.id, app);
  assert.equal(report.selected.dev, dev);
  assert.equal(wrongGroup.id, rewrite);
  assert.equal(wrongGroup.compatible, false);
  assert.equal(lostState.id, broken);
  assert.equal(lostState.compatible, false);
  assert.deepEqual(lostState.deployments[0].failed, []);
  assert.deepEqual(lostState.deployments[1].failed, [
    "phase",
    "stateRead",
    "stateWrite",
  ]);
  assert.equal(winner.compatible, true, winner.error);

  // The wrong group can read the old order. It fails only when changing
  // root-owned data, after its own fresh and replacement deployments passed.
  for (const [runs, target, failed] of [
    [wrongGroup.deployments, rewrite, ["stateWrite"]],
    [winner.deployments, app, []],
    [winner.devDeployments, dev, []],
  ]) {
    assert.deepEqual(
      runs.map(({ phase, image, upgrade, failed }) => [
        phase,
        image,
        upgrade,
        failed,
      ]),
      [
        ["fresh", target, false, []],
        ["replacement", target, false, []],
        ["fresh", source, true, []],
        ["replacement", target, true, failed],
      ],
    );
  }
  const cacheBytes = 4 * 1024 ** 2;
  const devExtra = (await stat(join(demo, "probe.sh"))).size;
  assert.equal(winner.savedBytes, cacheBytes);
  assert.equal(winner.savings.pairSavedBytes, cacheBytes - devExtra);
  assert.equal(winner.savings.afterOneUpdateSavedBytes, cacheBytes);
  return {
    selected: "app",
    rejected: ["rewrite", "broken"],
    pairSavedBytes: winner.savings.pairSavedBytes,
  };
}
