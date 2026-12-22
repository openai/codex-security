import assert from "node:assert/strict";
import { test } from "bun:test";
import { selectDeployment } from "../bin/optimize-container/scripts/deployment.mjs";
import { createLayerMeter } from "../bin/optimize-container/scripts/layers.mjs";

function image(Id: string, ...layers: [string, number][]) {
  const sizes = layers.map(([, bytes]) => bytes);
  return {
    Id,
    Size: sizes.reduce((total, n) => total + n, 0),
    RootFS: { Layers: layers.map(([name]) => name) },
    history: sizes.reverse().join("\n"),
  };
}

const originals = [
  image("a", ["old-a", 90], ["code-a", 10]),
  image("b", ["old-b", 90], ["code-b", 10]),
];
const apps = [
  image("app-a", ["base", 70], ["code-a", 10]),
  image("app-b", ["base", 70], ["code-b", 10]),
];

async function fixture(...extra: ReturnType<typeof image>[]) {
  const images = [...originals, ...apps, ...extra];
  const byId = new Map(images.map((item) => [item.Id, item]));
  const measureLayers = createLayerMeter(
    async (...args: string[]) => byId.get(args.at(-1)!)!.history,
  );
  return { byId, measurements: await measureLayers(images) };
}

test("two individually oversized pairs can win together by sharing app and dev layers", async () => {
  const tools = image("tools", ["base", 70], ["tools", 50]);
  const { byId, measurements } = await fixture(
    tools,
    image("dev-a", ["base", 70], ["tools", 50], ["code-a", 10]),
    image("dev-b", ["base", 70], ["tools", 50], ["code-b", 10]),
  );
  const services = ["a", "b"].map((id) => ({
    source: { id },
    candidates: [
      { id: "app-" + id, dev: "dev-" + id, compatible: true },
      { compatible: false },
    ],
  }));
  const configurations = [
    [null, null],
    [0, null],
    [0, 1],
    [0, 0],
  ];
  const report = selectDeployment(
    services,
    configurations,
    [],
    byId,
    measurements,
  );
  assert.equal(report.sourceBytes, 200);
  assert.equal(report.updateMode, "estimated");
  const [unchanged, single, failed, both] = report.configurations;
  assert.equal(unchanged.savedBytes, 0);
  assert.equal(single.savings.pairSavedBytes, -40);
  assert.equal(failed.compatible, false);
  assert.equal(report.selected, both);
  assert.equal(both.bytes, 90);
  assert.equal(both.devBytes, 140);
  assert.equal(both.savedBytes, 110);
  assert.equal(both.pairBytes, 160);
  assert.equal(both.rollbackBytes, 360);
  assert.equal(both.updateBytes, 20);
  assert.equal(both.savings.minimumSavedBytes, 40);

  const cached = selectDeployment(
    services,
    configurations,
    [tools],
    byId,
    measurements,
  );
  assert.equal(cached.selected.pairBytes, 40);
  assert.equal(cached.selected.rollbackBytes, 240);
  assert.equal(cached.selected.layerCosts.appIncrementalBytes, 20);
  assert.equal(cached.selected.savings.minimumSavedBytes, 110);
});

test("shared rebuilds can favor retaining one original over the smallest production set", async () => {
  const { byId, measurements } = await fixture(
    image("next-a", ["next", 100], ["a", 10]),
    image("next-b", ["next", 100], ["b", 10]),
    image("next-app-a", ["next", 100], ["new-a", 10]),
    image("next-app-b", ["rebuilt", 130], ["notice", 5]),
  );
  const services = ["a", "b"].map((id) => ({
    source: { id, update: "next-" + id },
    candidates: [
      {
        id: "app-" + id,
        dev: "app-" + id,
        compatible: true,
        layerCosts: { update: { app: "next-app-" + id } },
      },
    ],
  }));
  const report = selectDeployment(
    services,
    [
      [0, 0],
      [0, null],
    ],
    [],
    byId,
    measurements,
  );
  const [both, partial] = report.configurations;
  assert.equal(report.updateMode, "measured");
  assert.equal(report.sourceUpdateBytes, 120);
  assert.equal(both.updateBytes, 245);
  assert.equal(both.savings.afterOneUpdateSavedBytes, -15);
  assert.equal(partial.updateBytes, 120);
  assert.equal(partial.savedBytes, 20);
  assert.deepEqual(report.selected.indexes, [0, null]);
});

test("an unknown shared production cost blocks selection", async () => {
  // The common base could be the zero-byte layer or the 80-byte layer.
  const { byId, measurements } = await fixture(
    ...apps.map((app) => ({ ...app, history: "0\n80\n0" })),
  );
  const services = ["a", "b"].map((id) => ({
    source: { id },
    candidates: [{ id: "app-" + id, dev: "app-" + id, compatible: true }],
  }));
  const report = selectDeployment(services, [[0, 0]], [], byId, measurements);
  assert.equal(report.sourceBytes, 200);
  assert.equal(report.configurations[0].savedBytes, null);
  assert.equal(report.configurations[0].savings.minimumSavedBytes, null);
  assert.equal(report.selected, null);
});

test("each host counts shared service layers and measured refreshes only once", async () => {
  const peer = image("peer", ["base", 70]);
  const { byId, measurements } = await fixture(
    peer,
    image("next-a", ["next", 100], ["a", 10]),
    image("next-b", ["next", 100], ["b", 10]),
    image("next-app-a", ["base", 70], ["a", 5]),
    image("next-app-b", ["base", 70], ["b", 5]),
  );
  const services = ["a", "b"].map((id) => ({
    source: { id, update: "next-" + id },
    candidates: [
      {
        id: "app-" + id,
        dev: id,
        compatible: true,
        layerCosts: { update: { app: "next-app-" + id } },
      },
    ],
  }));
  const hosts = { app: 2, dev: 1, shared: 1 };
  const report = selectDeployment(
    services,
    [[0, 0]],
    [peer],
    byId,
    measurements,
    hosts,
  );
  assert.equal(report.selected.savings.pairSavedBytes, -20);
  assert.deepEqual(report.selected.layerCosts.fleet, {
    hosts,
    sourceBytes: 800,
    bytes: 460,
    migrationBytes: 60,
    sourceUpdateBytes: 360,
    updateBytes: 30,
    savedBytes: 340,
    afterOneUpdateSavedBytes: 670,
  });
});
