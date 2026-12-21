import assert from "node:assert/strict";
import { copyFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

const KiB = 1024;

// KiB above the shared BusyBox base. Each retained source needs the 96 KiB
// cache. Local devs share their app's 4 KiB payload, common devs share their
// 64 KiB tools with one another. Rollback keeps both originals as well.
const expected = [
  // indexes, production, dev, combined, rollback
  [[0, 0], 8, 136, 136, 240],
  [[1, 1], 8, 72, 80, 184],
  [[0, 1], 8, 136, 140, 244],
  [[1, 0], 8, 136, 140, 244],
  [[null, 0], 104, 168, 168, 172],
  [[0, null], 104, 168, 168, 172],
  [[null, 1], 104, 168, 172, 176],
  [[1, null], 104, 168, 172, 176],
  [[null, null], 104, 104, 104, 104],
];

export async function run(ctx) {
  // Fixed sizes isolate the effect of layer order. The two dev images for
  // each service have identical files, including a working checksum tool.
  const context = join(ctx.dir, "context");
  await mkdir(context);
  for (const file of ["Dockerfile", "probe.sh"])
    await copyFile(join(import.meta.dirname, file), join(context, file));
  await writeFile(join(context, "build-cache"), Buffer.alloc(96 * KiB));
  await writeFile(join(context, "tools"), "cksum /preview\n#".padEnd(64 * KiB));
  const names = ["notes", "reviews"];
  for (const name of names)
    await writeFile(join(context, name), name.padEnd(4 * KiB - 1) + "\n");

  const probe = await ctx.build("probe", context);
  const services = [];
  for (const SERVICE of names) {
    const build = (target) => ctx.build(target, context, { args: { SERVICE } });
    const source = await build("original");
    const app = await build("app");
    const local = await build("local-dev");
    const common = await build("common-dev");
    assert.equal(await ctx.command(source), SERVICE);
    const checksum = await ctx.command(local, "sh", "/tools");
    assert.match(checksum, /^\d+\s+4096\s+\/preview$/);
    assert.equal(await ctx.command(common, "sh", "/tools"), checksum);
    services.push({
      mode: "command",
      source,
      probe,
      checks: ["preview"],
      observations: ["service"],
      candidates: [
        { app, dev: local },
        { app, dev: common },
      ],
    });
  }

  const report = await ctx.compare("shared", {
    services,
    configurations: expected.map(([indexes]) => indexes),
  });
  assert.ifError(report.error);
  for (const service of report.services) {
    assert.ifError(service.source.error);
    const [local, common] = service.candidates;
    for (const pair of service.candidates)
      assert.equal(pair.compatible, true, pair.error);
    assert.equal(service.selected?.dev, local.dev);
    assert.equal(local.savings.pairSavedBytes, 32 * KiB);
    assert.equal(common.savings.pairSavedBytes, 28 * KiB);
  }

  const base = report.services[0].candidates[0].bytes - 4 * KiB;
  assert.equal(report.sourceBytes, base + 104 * KiB);
  assert.equal(report.sourceUpdateBytes, 8 * KiB);
  assert.equal(report.configurations.length, expected.length);
  for (const [i, result] of report.configurations.entries()) {
    const [indexes, production, dev, combined, rollback] = expected[i];
    assert.deepEqual(result.indexes, indexes);
    assert.equal(result.compatible, true, result.error);
    assert.equal(result.bytes, base + production * KiB);
    assert.equal(result.devBytes, base + dev * KiB);
    assert.equal(result.pairBytes, base + combined * KiB);
    assert.equal(result.rollbackBytes, base + rollback * KiB);
    assert.equal(result.updateBytes, 8 * KiB);
    assert.equal(result.savedBytes, (104 - production) * KiB);
    assert.equal(result.savings.pairSavedBytes, (104 - combined) * KiB);
    assert.equal(result.savings.afterOneUpdateSavedBytes, result.savedBytes);
  }
  assert.deepEqual(report.selected?.indexes, [1, 1]);
  const [local, common] = report.configurations;
  return {
    selected: "common",
    localPairSavedBytes: local.savings.pairSavedBytes,
    jointPairSavedBytes: common.savings.pairSavedBytes,
    rollbackExtraBytes: common.rollbackBytes - report.sourceBytes,
  };
}
