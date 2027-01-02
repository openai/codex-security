import assert from "node:assert/strict";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

const cacheBytes = 2 * 1024 ** 2;
const dictionaryBytes = 8 * 1024 ** 2;
const spanishBytes = 4096;
const notice = "Test fixture\n";
const diagnostic = "exec /bin/sh /say.sh version\n";

export async function releaseCheck(ctx, dir) {
  return {
    args: ["version"],
    checks: ["version"],
    probe: await ctx.build("probe", dir, {
      args: { EXPECTED: "v2", CHECK: "version" },
    }),
  };
}

export async function prepare(ctx) {
  const dir = join(ctx.dir, "build");
  await mkdir(dir);
  for (const file of ["Dockerfile", "probe.sh", "say.sh"])
    await copyFile(join(import.meta.dirname, file), join(dir, file));
  const program = await readFile(join(dir, "say.sh"), "utf8");
  await writeFile(join(dir, "dict"), "hello\n".padEnd(dictionaryBytes, "x"));
  await writeFile(join(dir, "es"), "hola\n".padEnd(spanishBytes, "y"));
  await writeFile(join(dir, "build-cache"), Buffer.alloc(cacheBytes, "z"));
  await writeFile(join(dir, "NOTICE"), notice);
  await writeFile(join(dir, "diagnose.sh"), diagnostic);
  return {
    dir,
    programBytes: Buffer.byteLength(program),
    async update() {
      await writeFile(
        join(dir, "say.sh"),
        program.replace("printf v1", "printf v2"),
      );
    },
  };
}

async function build(ctx) {
  const { dir, programBytes, update } = await prepare(ctx);
  const targets = ["source", "missing", "packed", "split"];
  const ids = {};
  for (const target of targets) {
    ids[target] = await ctx.build(target, dir);
    assert.equal(await ctx.command(ids[target], "version"), "v1");
    if (target !== "source")
      ids[target + "-dev"] = await ctx.build(target + "-dev", dir);
  }
  for (const [lang, EXPECTED] of Object.entries({ en: "hello", es: "hola" }))
    ids[lang] = await ctx.build("probe", dir, { args: { EXPECTED } });

  // Apply exactly the same application change to all four layouts.
  await update();
  for (const target of targets) {
    const id = await ctx.build(target, dir);
    assert.equal(await ctx.command(id, "version"), "v2");
    ids[target + "-v2"] = id;
  }
  await ctx.save("ids", ids);
  return { ids, programBytes };
}

function checkRuns(runs, image) {
  assert.deepEqual(
    runs.map(({ phase, status, failed, image }) => [
      phase,
      image,
      status,
      failed,
    ]),
    [
      ["fresh", image, "exited 0 false", []],
      ["replacement", image, "exited 0 false", []],
    ],
  );
}

export async function run(ctx) {
  const { ids, programBytes } = await build(ctx);
  const names = ["missing", "packed", "split"];
  const plan = {
    source: ids.source,
    mode: "command",
    probe: ids.en,
    checks: ["greeting"],
    args: ["en"],
    candidates: names.map((name) => ({
      app: ids[name],
      dev: ids[name + "-dev"],
    })),
  };

  // The missing dictionary still yields exit 0. Only the Spanish content
  // assertion distinguishes it from a complete image.
  const english = await ctx.compare("english", plan);
  const validated = {
    ...plan,
    validation: [{ probe: ids.es, checks: ["greeting"], args: ["es"] }],
  };
  const estimated = await ctx.compare("both", validated);

  // A correct app cannot compensate for its dev image failing the same
  // reserved check. A bad reference must stop the comparison altogether.
  const devFailure = await ctx.compare("dev-failure", {
    ...validated,
    candidates: [{ app: ids.split, dev: ids["missing-dev"] }],
  });
  assert.equal(devFailure.selected, null);
  const [devTrial] = devFailure.candidates[0].validation;
  checkRuns(devTrial.deployments, ids.split);
  assert.deepEqual(devTrial.devDeployments[0].failed, ["greeting"]);
  const badReference = await ctx.compare("bad-reference", {
    ...validated,
    validation: [{ probe: ids.es, checks: ["greeting"] }],
  });
  assert.ok(badReference.source.error);
  assert.deepEqual(badReference.source.validation[0].deployments[0].failed, [
    "greeting",
  ]);
  assert.deepEqual(badReference.candidates, []);
  assert.equal(badReference.selected, null);

  const measuredPlan = {
    ...validated,
    updatedSource: ids["source-v2"],
    updateValidation: await releaseCheck(ctx, join(ctx.dir, "build")),
    candidates: plan.candidates.map((pair, i) => ({
      ...pair,
      updatedApp: ids[names[i] + "-v2"],
    })),
  };
  const { candidates, ...review } = measuredPlan;
  await ctx.save("proposals", candidates);
  const measured = await ctx.compare("measured", {
    ...review,
    proposal: "proposals.json",
  });
  const regressing = await ctx.compare("no-split", {
    ...measuredPlan,
    candidates: measuredPlan.candidates.slice(0, 2),
  });

  // Either mistake would make a working v1 pair look cheap to update.
  // The dev image has a distinct ID but still runs the old program.
  const split = measuredPlan.candidates[2];
  const invalid = await ctx.compare("invalid-updates", {
    ...measuredPlan,
    candidates: [split.app, split.dev].map((updatedApp) => ({
      ...split,
      updatedApp,
    })),
  });
  assert.ifError(invalid.source.error);
  assert.equal(invalid.selected, null);
  const [unchanged, wrongTarget] = invalid.candidates;
  assert.match(unchanged.error, /unchanged/i);
  assert.equal(wrongTarget.updateValidation.verified, false);
  assert.deepEqual(wrongTarget.updateValidation.deployments[0].failed, [
    "version",
  ]);

  // Grade from file lengths and COPY boundaries, without the optimizer's
  // layer reader or ranker. The changed packed layer invalidates NOTICE too.
  const packedBytes =
    dictionaryBytes + spanishBytes + programBytes + notice.length;
  for (const [report, winner, measuredUpdate] of [
    [english, "missing", false],
    [estimated, "packed", false],
    [measured, "split", true],
    [regressing, null, true],
  ]) {
    assert.equal(report.source.id, ids.source);
    assert.ifError(report.source.error);
    assert.ifError(report.error);
    assert.equal(report.updateMode, measuredUpdate ? "measured" : "estimated");
    if (winner) {
      assert.equal(report.selected?.id, ids[winner]);
      assert.equal(report.selected.dev, ids[winner + "-dev"]);
    } else assert.equal(report.selected, null);
    checkRuns(report.source.deployments, ids.source);
    if (measuredUpdate) {
      assert.equal(report.source.updateValidation.verified, true);
      checkRuns(report.source.updateValidation.deployments, ids["source-v2"]);
    }
    if (report !== english) {
      assert.equal(report.source.validation[0].probe, ids.es);
      checkRuns(report.source.validation[0].deployments, ids.source);
    }
    const offered = report === regressing ? names.slice(0, 2) : names;
    assert.deepEqual(
      report.candidates.map((pair) => pair.id),
      offered.map((name) => ids[name]),
    );
    for (const [i, name] of offered.entries()) {
      const pair = report.candidates[i];
      assert.equal(pair.dev, ids[name + "-dev"]);
      checkRuns(pair.deployments, pair.id);
      checkRuns(pair.devDeployments, pair.dev);
      assert.deepEqual(pair.layerCosts.warnings, []);
      const missing = name === "missing";
      const packed = name === "packed";
      const cold = cacheBytes + (missing ? spanishBytes : 0);
      assert.equal(pair.savedBytes, cold);

      if (report !== english) {
        const [es] = pair.validation;
        if (missing) {
          assert.equal(pair.compatible, false);
          assert.equal(es.compatible, false);
          assert.equal(es.deployments[0].status, "exited 0 false");
          assert.deepEqual(es.deployments[0].failed, ["greeting"]);
          continue;
        }
        assert.equal(es.compatible, true);
        checkRuns(es.deployments, pair.id);
        checkRuns(es.devDeployments, pair.dev);
      }
      assert.equal(pair.compatible, true, pair.error);
      const estimate = packed ? notice.length : programBytes;
      const update = measuredUpdate && packed ? packedBytes : estimate;
      assert.equal(pair.layerCosts.sourceLastNonemptyLayerBytes, programBytes);
      assert.equal(pair.layerCosts.appLastNonemptyLayerBytes, estimate);
      if (measuredUpdate) {
        assert.equal(pair.updateValidation.verified, true);
        checkRuns(pair.updateValidation.deployments, ids[name + "-v2"]);
        assert.deepEqual(pair.layerCosts.update, {
          source: ids["source-v2"],
          app: ids[name + "-v2"],
          sourceBytes: programBytes,
          appBytes: update,
        });
      }
      assert.equal(pair.savings.pairSavedBytes, cold - diagnostic.length);
      assert.equal(
        pair.savings.afterOneUpdateSavedBytes,
        cold + programBytes - update,
      );
      assert.equal(
        pair.savings.blockers.length,
        measuredUpdate && packed ? 1 : 0,
      );
    }
  }
  return {
    translation: { englishOnly: "missing", withSpanish: "packed" },
    update: {
      measured: "split",
      withoutSplit: "keep",
      rejectedUpdates: ["unchanged", "wrong-target"],
      packedEstimateBytes:
        estimated.selected.layerCosts.appLastNonemptyLayerBytes,
      packedUpdateBytes: measured.candidates[1].layerCosts.update.appBytes,
      splitUpdateBytes: measured.selected.layerCosts.update.appBytes,
    },
  };
}
