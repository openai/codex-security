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
const configurations = expected.map(([indexes]) => indexes);
const names = ["notes", "reviews"];
const dependencyBytes = 4 * KiB;

async function checkUpdates(ctx, context, originals, base) {
  const preview = "awk '{print $1}' /dependency\n";
  const updated = "awk '{print $1 \"-v2\"}' /dependency\n";
  const updateValidation = {
    probe: await ctx.build("probe", context, { args: { SUFFIX: "-v2" } }),
    checks: ["preview"],
    observations: ["service"],
  };
  const services = [];
  for (const [i, name] of names.entries()) {
    const build = (target, PREFIX = "base") =>
      ctx.build(target, context, { args: { PREFIX } });
    await copyFile(join(context, name), join(context, "dependency"));
    await writeFile(join(context, "preview"), preview);
    const source = await build("split", "cached");
    assert.equal(await ctx.command(source), name);
    const targets = ["bundled", "split"];
    const candidates = [];
    for (const target of targets) {
      const app = await build(target);
      const dev = await build(target, "tools");
      candidates.push({ app, dev });
    }

    const equipped = i === 0 ? await build("equipped") : null;
    // Check the changed output independently of the CLI's release probe.
    await writeFile(join(context, "preview"), updated);
    const updatedSource = await build("split", "cached");
    assert.equal(await ctx.command(updatedSource), name + "-v2");
    for (const [j, target] of targets.entries()) {
      const updatedApp = await build(target);
      assert.equal(await ctx.command(updatedApp), name + "-v2");
      candidates[j].updatedApp = updatedApp;
    }
    const service = {
      ...originals[i],
      source,
      updatedSource,
      updateValidation,
      candidates,
    };
    services.push(service);
    if (equipped) {
      // Reusing the same image for both roles saves only the preview script
      // on a shared host but adds 64 KiB of tools on every production host.
      const tie = await ctx.compare("near-tie", {
        ...service,
        candidates: [
          { app: equipped, dev: equipped, updatedApp: await build("equipped") },
          { ...candidates[1], dev: equipped },
        ],
      });
      const [same, lean] = tie.candidates;
      assert.equal(same.bytes - lean.bytes, 64 * KiB);
      assert.equal(
        same.savings.minimumSavedBytes - lean.savings.minimumSavedBytes,
        Buffer.byteLength(preview),
      );
      assert.equal(tie.selected?.id, lean.id);
    }
  }

  const report = await ctx.compare("measured", { services, configurations });
  assert.ifError(report.error);
  assert.equal(report.updateMode, "measured");
  for (const service of report.services) {
    assert.equal(service.source.updateValidation.verified, true);
    for (const pair of service.candidates)
      assert.equal(pair.updateValidation.verified, true);
  }
  const payload = dependencyBytes + Buffer.byteLength(preview);
  const refresh = 2 * Buffer.byteLength(updated);
  const sourceBytes = base + 96 * KiB + 2 * payload;
  assert.equal(report.sourceBytes, sourceBytes);
  assert.equal(report.sourceUpdateBytes, refresh);
  assert.equal(report.configurations.length, configurations.length);
  for (const [i, result] of report.configurations.entries()) {
    const indexes = configurations[i];
    assert.deepEqual(result.indexes, indexes);
    assert.equal(result.compatible, true, result.error);
    // Each replacement adds two payloads on different parents. Both devs
    // share tools, and only a bundled update recopies its dependency.
    const count = indexes.filter((index) => index !== null).length;
    const bundled = indexes.filter((index) => index === 0).length;
    const tools = count ? 64 * KiB : 0;
    const production = base + 2 * payload + (count < 2 ? 96 * KiB : 0);
    assert.equal(result.bytes, production);
    assert.equal(result.devBytes, production + tools);
    assert.equal(result.pairBytes, production + tools + count * payload);
    assert.equal(
      result.rollbackBytes,
      sourceBytes + tools + 2 * count * payload,
    );
    assert.equal(result.updateBytes, refresh + bundled * dependencyBytes);
  }
  assert.deepEqual(report.selected?.indexes, [1, 1]);
}

export async function run(ctx) {
  // Fixed sizes isolate the effect of layer order. The two dev images for
  // each service have identical files, including a working checksum tool.
  const context = join(ctx.dir, "context");
  await mkdir(context);
  for (const file of ["Dockerfile", "probe.sh"])
    await copyFile(join(import.meta.dirname, file), join(context, file));
  await writeFile(join(context, "build-cache"), Buffer.alloc(96 * KiB));
  await writeFile(join(context, "tools"), "cksum /preview\n#".padEnd(64 * KiB));
  for (const name of names)
    await writeFile(
      join(context, name),
      name.padEnd(dependencyBytes - 1) + "\n",
    );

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

  const report = await ctx.compare("shared", { services, configurations });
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

  const base = report.services[0].candidates[0].bytes - dependencyBytes;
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
  await checkUpdates(ctx, context, services, base);
  const [local, common] = report.configurations;
  return {
    selected: "common",
    nearTie: "split",
    localPairSavedBytes: local.savings.pairSavedBytes,
    jointPairSavedBytes: common.savings.pairSavedBytes,
    rollbackExtraBytes: common.rollbackBytes - report.sourceBytes,
  };
}
