import assert from "node:assert/strict";

export async function run(ctx) {
  const source = ctx.scanner;
  const probe = await ctx.build("probe", import.meta.dirname);
  const app = await ctx.build("compact", import.meta.dirname, {
    args: { SCANNER: await ctx.tag(source) },
  });
  const help = await ctx.command(source, "--help");
  assert.match(help, /Usage: codex-security\b/);
  assert.equal(await ctx.command(app, "--help"), help);

  // Exercise the packaged entrypoint against a synthetic, empty input. The
  // second scan must archive the first and recognize its recurring findings.
  const report = await ctx.compare("scanner", {
    mode: "command",
    source,
    probe,
    args: [
      "scan",
      "/input",
      "--mock",
      "--headless",
      "--json",
      "--output-dir",
      "/output/current",
      "--archive-existing",
    ],
    state: ["/state", "/output", "/input"],
    checks: [
      "commandResult",
      "stateRead",
      "stateWrite",
      "mockFindings",
      "sarif",
    ],
    candidates: [{ app, dev: source }],
  });

  assert.ifError(report.source.error);
  const [candidate] = report.candidates;
  assert.equal(candidate.compatible, true, candidate.error);
  for (const [runs, target] of [
    [report.source.deployments, source],
    [candidate.deployments, app],
    [candidate.devDeployments, source],
  ]) {
    const expected = [
      ["fresh", target, false],
      ["replacement", target, false],
    ];
    if (target === app)
      expected.push(["fresh", source, true], ["replacement", app, true]);
    assert.deepEqual(
      runs.map(({ phase, image, upgrade }) => [phase, image, upgrade]),
      expected,
    );
    for (const run of runs) {
      assert.equal(run.status, "exited 0 false");
      assert.deepEqual(run.failed, []);
    }
  }
  assert.ok(candidate.savedBytes > 0, "Expected a smaller flattened scanner");
  const { pairSavedBytes, afterOneUpdateSavedBytes } = candidate.savings;
  assert.ok(
    pairSavedBytes < 0 || afterOneUpdateSavedBytes < 0,
    "Expected the retained dev image or one update to outweigh app savings",
  );
  assert.equal(report.selected, null, "Flattening should be declined");
  return {
    selected: "keep",
    rejected: "flat",
    savedBytes: candidate.savedBytes,
    pairSavedBytes,
    afterOneUpdateSavedBytes,
  };
}
