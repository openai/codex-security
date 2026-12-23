import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { test } from "bun:test";
import {
  priceComparison,
  selectDeployment,
} from "../bin/optimize-container/scripts/deployment.mjs";
import {
  assessSavings,
  candidatePricing,
  createLayerMeter,
  hasUnpricedTie,
  selectPair,
  parseHosts,
  scoreSavings,
} from "../bin/optimize-container/scripts/layers.mjs";

function layerCosts(
  measure: ReturnType<typeof createLayerMeter>,
  ...args: Parameters<typeof candidatePricing>
) {
  const { images, price } = candidatePricing(...args);
  return measure(images, price);
}

function image(Id: string, Size: number, ...Layers: string[]) {
  return { Id, Size, RootFS: { Layers } };
}

function histories(rows: Record<string, string>) {
  return createLayerMeter(async (...args: string[]) => {
    assert.ok(args.includes("--human=false"));
    const row = rows[args.at(-1)!];
    if (!row) throw new Error("history unavailable");
    return row;
  });
}

test("deduplicates only common parent chains and skips history metadata", async () => {
  const source = image("source", 100, "base", "tools", "payload");
  const app = image("app", 75, "base", "runtime", "payload");
  const dev = image("dev", 80, "base", "runtime", "shell");
  const measure = histories({
    source: "0\n5\n45\n0\n50",
    app: "5\n20\n0\n50",
    dev: "10\n20\n50",
  });
  assert.deepEqual(await layerCosts(measure, source, app, dev), {
    sourceAppSharedBytes: 50,
    appIncrementalBytes: 25,
    appDevSharedBytes: 70,
    pairBytes: 85,
    sourceLastNonemptyLayerBytes: 5,
    appLastNonemptyLayerBytes: 5,
    warnings: [],
  });
});

test("flattening can increase update cost despite reducing gross size", async () => {
  const source = image("source", 100, "base", "payload");
  const app = image("flat", 97, "flattened", "empty");
  const calls: string[] = [];
  const measureLayers = createLayerMeter(async (...args: string[]) => {
    calls.push(args.at(-1)!);
    return args.at(-1) === "source" ? "60\n40" : "0\n0\n97";
  });
  const result = await layerCosts(measureLayers, source, app, app);
  await measureLayers([source, app]);
  assert.deepEqual(calls, ["source", "flat"]);
  assert.equal(result.appIncrementalBytes, 97);
  assert.equal(result.pairBytes, 97);
  assert.equal(result.sourceLastNonemptyLayerBytes, 60);
  assert.equal(result.appLastNonemptyLayerBytes, 97);
  const savings = assessSavings(source.Size, {
    savedBytes: 3,
    layerCosts: result,
  });
  assert.equal(savings.afterOneUpdateSavedBytes, -34);
  assert.equal(savings.pairSavedBytes, 3);
  assert.match(savings.blockers.join(" "), /update/);
});

test("uses both histories to account for a shared zero-byte WORKDIR layer", async () => {
  const first = image("first", 105, "runtime", "workdir", "notes");
  const second = image("second", 107, "runtime", "workdir", "reviews");
  const measure = histories({
    first: "0\n5\n0\n0\n100",
    second: "0\n7\n0\n0\n100",
  });
  const result = await layerCosts(measure, first, first, second);
  assert.equal(result.appDevSharedBytes, 100);
  assert.equal(result.pairBytes, 112);
});

test("ambiguous, unavailable or inconsistent history leaves estimates unknown", async () => {
  const source = image("source", 10, "base", "empty", "a");
  const app = image("app", 9, "base", "empty", "b");
  const dev = image("dev", 11, "base", "empty", "c");
  // The zero-byte filesystem layer could fall before or after the 9.
  const measure = histories({ app: "0\n9\n0\n0", dev: "4\n0\n5" });
  const result = await layerCosts(measure, source, app, dev);
  assert.deepEqual((await measure([app])).warnings, []);
  assert.equal(result.sourceLastNonemptyLayerBytes, null);
  assert.equal(result.appLastNonemptyLayerBytes, 9);
  assert.equal(result.appIncrementalBytes, null);
  assert.equal(result.pairBytes, null);
  assert.match(result.warnings.join("\n"), /history unavailable/);
  assert.match(result.warnings.join("\n"), /inspected size/);
  const savings = assessSavings(source.Size, {
    savedBytes: 1,
    layerCosts: result,
  });
  assert.equal(savings.minimumSavedBytes, null);
  assert.equal(savings.blockers.length, 2);
});

test("a matching total cannot validate an impossible layer count", async () => {
  const source = image("source", 100, "base", "payload");
  const app = image("app", 80, "flat");
  const measure = histories({ source: "100", app: "30\n50" });
  const costs = await layerCosts(measure, source, app, app);
  assert.equal(costs.pairBytes, 80);
  assert.equal(costs.sourceLastNonemptyLayerBytes, null);
  assert.equal(costs.appLastNonemptyLayerBytes, null);
  assert.equal(costs.warnings.length, 2);
});

// The original is 100 bytes with a 10 byte update.
function pair(
  bytes: number,
  pairBytes: number | null,
  update: number | null,
  incremental: number | null = bytes,
) {
  const layerCosts = {
    pairBytes,
    appIncrementalBytes: incremental,
    sourceLastNonemptyLayerBytes: 10,
    appLastNonemptyLayerBytes: update,
  };
  const savedBytes = 100 - bytes;
  return {
    bytes,
    devBytes: 80,
    compatible: true,
    layerCosts,
    savedBytes,
    savings: assessSavings(100, { savedBytes, layerCosts }),
  };
}

test("a compatible smaller app can still lose to keeping the original", () => {
  for (const candidate of [
    pair(80, 101, 5),
    pair(80, 95, 31),
    pair(80, null, 5),
    pair(80, 95, null),
    pair(100, 100, 5),
    { ...pair(80, 90, 5), compatible: false },
  ])
    assert.equal(selectPair([candidate]), null);
  // A smaller app that breaks even on both scenarios is still useful.
  assert.ok(selectPair([pair(80, 100, 30)]));
});

function priced(bytes: number, joint: number, update: number) {
  const savedBytes = 100_000 - bytes;
  return {
    compatible: true,
    bytes,
    savedBytes,
    layerCosts: { appIncrementalBytes: bytes },
    savings: scoreSavings(savedBytes, 100_000, joint, 10_000, update),
  };
}

test("break near ties against the best eligible minimum, without drifting across candidates", () => {
  const shared = priced(90_000, 90_000, 10_000);
  const lean = priced(30_000, 91_024, 10_000);
  const beyond = priced(20_000, 91_025, 10_000);
  const broken = { ...priced(10_000, 10_000, 10_000), compatible: false };
  for (const options of [
    [broken, shared, lean, beyond],
    [beyond, lean, shared, broken],
    [lean, beyond, shared, broken],
  ])
    assert.equal(selectPair(options), lean);
});

test("both sharing and update size can independently reverse the app size ranking", () => {
  const balanced = priced(80_000, 90_000, 20_000);
  assert.equal(balanced.savings.minimumSavedBytes, 10_000);
  for (const smaller of [
    priced(70_000, 95_000, 10_000),
    priced(70_000, 85_000, 35_000),
  ]) {
    assert.equal(selectPair([smaller]), smaller);
    assert.equal(selectPair([smaller, balanced]), balanced);
    assert.equal(selectPair([balanced, smaller]), balanced);
  }
});

test("break ties with the other saving, cached migration cost, then image sizes and plan order", () => {
  const first = pair(80, 90, 20, 5);
  const better = pair(80, 90, 15, 10);
  assert.equal(selectPair([first, better]), better);
  assert.equal(selectPair([pair(80, 90, 20, 10), first]), first);
  assert.equal(selectPair([pair(80, 90, 20, null), first]), first);
  assert.equal(selectPair([first, pair(75, 90, 25, 5)]).bytes, 75);
  assert.equal(selectPair([first, { ...first, devBytes: 75 }]).devBytes, 75);
  assert.equal(selectPair([first, { ...first }]), first);
});

test("missing tie-break costs matter only when a challenger could win", () => {
  const known = pair(80, 90, 20, 10);
  const missing = pair(80, 90, 20, null);
  const dev = { ...known, devBytes: null };
  const uncertain = (...options: object[]) =>
    hasUnpricedTie(options, selectPair(options));
  assert.equal(uncertain(known, missing), true);
  assert.equal(uncertain(known, dev), true);
  assert.equal(uncertain(missing), false);
  assert.equal(uncertain(pair(80, 90, 19), missing), false);
  assert.equal(uncertain(pair(80, 90, 20, 5), dev), false);
  // A zero-byte migration already wins a tie on plan order.
  assert.equal(uncertain(pair(80, 90, 20, 0), missing), false);
  const fleet = (migrationBytes: number | null) => ({
    ...known,
    layerCosts: {
      ...known.layerCosts,
      fleet: { savedBytes: 5, afterOneUpdateSavedBytes: 5, migrationBytes },
    },
  });
  assert.equal(uncertain(fleet(10), fleet(null)), true);
});

test("identical migration targets stay tied on each active host role", () => {
  const first = { ...pair(80, 90, 20, null), id: "app", dev: "dev" };
  const second = { ...first, dev: "other", devBytes: 78 };
  const uncertain = (other: typeof first, hosts?: object) => {
    const fleet = hosts && {
      hosts,
      migrationBytes: null,
      savedBytes: 5,
      afterOneUpdateSavedBytes: 5,
    };
    const options = [first, other].map((p) => ({
      ...p,
      layerCosts: { ...p.layerCosts, fleet },
    }));
    return hasUnpricedTie(options, selectPair(options));
  };
  assert.equal(uncertain(second), false);
  assert.equal(uncertain(second, { app: 1 }), false);
  assert.equal(uncertain(second, { app: 1, dev: 1 }), true);
  assert.equal(uncertain({ ...first, id: "other" }, { dev: 1 }), false);
  const swapped = { ...first, id: first.dev, dev: first.id };
  assert.equal(uncertain(swapped, { shared: 1 }), false);
  assert.equal(uncertain(swapped, { shared: 1, app: 1 }), true);
  assert.equal(uncertain(swapped, { app: 2, dev: 2, shared: 1 }), false);
  assert.equal(uncertain(swapped, { app: 1, dev: 2 }), true);
});

test("configuration ties compare image sets including retained originals", () => {
  const services = [
    { source: { id: "a" }, candidates: [{ id: "b", dev: "b" }] },
    { source: { id: "b" }, candidates: [{ id: "a", dev: "a" }] },
    { source: { id: "c" }, candidates: [{ id: "app", dev: "dev" }] },
  ];
  const retained = {
    ...pair(80, 90, 20, null),
    indexes: [null, null, 0],
    devBytes: null,
  };
  const swapped = { ...retained, indexes: [0, 0, 0] };
  const options = [retained, swapped];
  assert.equal(hasUnpricedTie(options, retained, services), false);
  // Both originals remain cached even when only one is requested.
  services[0]!.candidates[0]!.id = "a";
  assert.equal(hasUnpricedTie(options, retained, services), false);
  services[0]!.candidates[0]!.dev = "other";
  assert.equal(hasUnpricedTie(options, retained, services), true);
});

test("a missing joint dev footprint cannot undercut its largest inspected image", () => {
  const same = { id: "app", dev: "dev", devBytes: 60 };
  const services = [
    { source: { id: "original" }, candidates: [same] },
    {
      source: { id: "app", bytes: 80 },
      candidates: [same, { ...same, dev: "big", devBytes: 100 }],
    },
  ];
  const known = { ...pair(80, 90, 20), indexes: [0, 0], devBytes: 60 };
  const missing = { ...known, indexes: [0, 1], devBytes: null };
  const retained = { ...missing, indexes: [0, null] };
  assert.equal(
    hasUnpricedTie([missing, retained, known], known, services),
    false,
  );
  services[1]!.candidates[1]!.devBytes = 40;
  // The other service still needs 60 bytes. Only plan order can now flip.
  assert.equal(hasUnpricedTie([known, missing], known, services), false);
  assert.equal(hasUnpricedTie([missing, known], known, services), true);
});

test("a cached toolchain changes the winner without double-counting nested prefixes", async () => {
  const source = image("source", 100, "old", "code");
  const app = image("app", 60, "base", "payload");
  const integrated = image("integrated", 80, "base", "payload", "tools");
  const independent = image("independent", 80, "base", "tools", "payload");
  const sibling = image("sibling", 85, "base", "tools", "other");
  const base = image("base", 50, "base");
  const measureLayers = histories({
    source: "10\n90",
    app: "10\n50",
    integrated: "20\n10\n50",
    independent: "10\n20\n50",
    sibling: "15\n20\n50",
    base: "50",
  });
  async function assess(
    dev: ReturnType<typeof image>,
    peers: ReturnType<typeof image>[],
  ) {
    const costs = await layerCosts(measureLayers, source, app, dev, peers);
    return {
      ...pair(60, costs.pairBytes, 10),
      layerCosts: costs,
      savings: assessSavings(100, { savedBytes: 40, layerCosts: costs }),
    };
  }
  const originalChoice = await assess(integrated, []);
  assert.equal(
    selectPair([await assess(independent, []), originalChoice]),
    originalChoice,
  );
  const peers = [sibling, base, base];
  const shared = await assess(independent, peers);
  assert.equal(shared.savings.pairSavedBytes, 80);
  assert.equal(shared.savings.afterOneUpdateSavedBytes, 40);
  assert.equal(shared.layerCosts.appIncrementalBytes, 10);
  assert.equal(selectPair([await assess(integrated, peers), shared]), shared);
  // The source may also share a large prefix with an installed image.
  const retained = await assess(integrated, [image("old", 90, "old")]);
  assert.equal(retained.savings.pairSavedBytes, -70);
  assert.equal(selectPair([retained]), null);
});

test("a tiny notice layer cannot hide the measured cost of replacing the app", async () => {
  const source = image("source", 100, "base", "v1", "notice");
  const updatedSource = image("source2", 101, "base", "v2", "notice");
  const app = image("app", 80, "flat-v1", "notice");
  const updatedApp = image("app2", 81, "flat-v2", "notice");
  const measure = histories({
    source: "1\n9\n90",
    source2: "1\n10\n90",
    app: "1\n79",
    app2: "1\n80",
  });
  const costs = await layerCosts(measure, source, app, app, [updatedApp], {
    updatedSource,
    updatedApp,
  });
  assert.equal(costs.sourceLastNonemptyLayerBytes, 1);
  assert.equal(costs.appLastNonemptyLayerBytes, 1);
  // Cold install and refresh are independent of other installed images.
  assert.ok("update" in costs);
  assert.deepEqual(costs.update, {
    source: updatedSource.Id,
    app: updatedApp.Id,
    sourceBytes: 11,
    appBytes: 81,
  });
  const savings = assessSavings(100, { savedBytes: 20, layerCosts: costs });
  assert.equal(savings.afterOneUpdateSavedBytes, -50);
  assert.match(savings.blockers.join(" "), /measured update/);
  assert.equal(selectPair([{ ...pair(80, 80, 1), savings }]), null);
});

test("ambiguous measured refresh cannot fall back to a passing estimate", async () => {
  const source = image("source", 100, "source");
  const app = image("app", 81, "base", "v1", "notice");
  const updatedApp = image("app2", 81, "base", "v2", "notice");
  const measureLayers = histories({
    source: "100",
    base: "80",
    app: "0\n1\n80\n0",
    app2: "0\n1\n80\n0",
  });
  const costs = await layerCosts(measureLayers, source, app, app, [], {
    updatedSource: source,
    updatedApp,
  });
  assert.ok("update" in costs);
  assert.equal(costs.update.sourceBytes, 0);
  assert.match(costs.warnings.join(" "), /unchanged image ID/);
  assert.equal(costs.update.appBytes, null);
  assert.equal(costs.appLastNonemptyLayerBytes, 1);
  const savings = assessSavings(100, { savedBytes: 19, layerCosts: costs });
  assert.equal(savings.afterOneUpdateSavedBytes, null);
  assert.equal(savings.minimumSavedBytes, null);
  assert.match(savings.blockers.join(" "), /Unknown measured update/);

  // An image with the exact shared chain can resolve the ambiguity.
  const base = image("base", 80, "base");
  const { additional } = await measureLayers([app, updatedApp, base]);
  assert.equal(additional([app, updatedApp]), null);
  assert.equal(additional([app, updatedApp, base]), 82);
  assert.equal(additional([base, updatedApp, app]), 82);
});

test("joint rollout and rollback count each chain once above the actual cache", async () => {
  const previous = image("previous", 80, "base", "tools", "old");
  const current = image("current", 82, "base", "tools", "new");
  const alias = image("alias", 82, "base", "tools", "new");
  const sibling = image("sibling", 55, "base", "other");
  const measureLayers = histories({
    previous: "10\n20\n50",
    current: "12\n20\n50",
    alias: "12\n20\n50",
    sibling: "5\n50",
  });
  const { additional } = await measureLayers([
    previous,
    current,
    alias,
    sibling,
  ]);
  const rollout = [current, alias, current, sibling];
  assert.equal(additional(rollout), 87);
  assert.equal(additional(rollout, [previous, previous]), 17);
  assert.equal(additional([previous, ...rollout]), 97);
  assert.equal(additional([previous], rollout), 10);
  assert.equal(additional([previous], [previous, ...rollout]), 0);
  assert.equal(additional([]), 0);
});

test("unknown aggregate production savings block selection and unknown dev sizes lose ties", () => {
  const savings = scoreSavings(null, 100, 80, 10, 5);
  assert.equal(savings.minimumSavedBytes, null);
  assert.equal(savings.afterOneUpdateSavedBytes, null);
  assert.match(savings.blockers.join(" "), /Unknown production/);
  const known = pair(80, 90, 10);
  const unknown = { ...known, devBytes: null };
  assert.equal(selectPair([known, unknown]), known);
  assert.equal(selectPair([unknown, known]), known);
});

test("host counts name disjoint groups with a positive safe integer total", () => {
  assert.equal(parseHosts(undefined), undefined);
  assert.deepEqual(parseHosts({ shared: 3 }), { app: 0, dev: 0, shared: 3 });
  for (const hosts of [
    null,
    1,
    [],
    {},
    { shared: 0 },
    { app: -1, shared: 2 },
    { app: 0.5 },
    { dev: "1" },
    { dev: null },
    { app: 1, other: 2 },
    { app: Number.MAX_SAFE_INTEGER, dev: 1 },
  ])
    assert.throws(() => parseHosts(hosts), /hosts/);
});

test("separate hosts can reuse a stock dev image that would cost too much on a shared host", async () => {
  const source = image("source", 100, "base", "old");
  const app = image("app", 30, "base", "app");
  const shared = image("shared", 80, "base", "both");
  const peer = image("peer", 10, "base");
  const update = {
    updatedSource: image("next", 95, "base", "next"),
    updatedApp: image("addon", 104, "base", "old", "addon"),
  };
  const meter = histories({
    source: "90\n10",
    app: "20\n10",
    shared: "70\n10",
    peer: "10",
    next: "85\n10",
    addon: "4\n90\n10",
  });
  async function assess(target: typeof app, dev: typeof app, hosts: object) {
    const costs = await layerCosts(
      meter,
      source,
      target,
      dev,
      [peer],
      update,
      parseHosts(hosts),
    );
    const savedBytes = source.Size - target.Size;
    return {
      compatible: true,
      bytes: target.Size,
      layerCosts: costs,
      savings: assessSavings(source.Size, { savedBytes, layerCosts: costs }),
    };
  }
  const mixed = { app: 2, dev: 1, shared: 1 };
  const lean = await assess(app, source, mixed);
  assert.equal(lean.savings.pairSavedBytes, -20);
  assert.ok("fleet" in lean.layerCosts);
  assert.deepEqual(lean.layerCosts.fleet, {
    hosts: mixed,
    sourceBytes: 360,
    bytes: 240,
    migrationBytes: 60,
    // A shared host already has the "old" layer through the dev image.
    sourceUpdateBytes: 255,
    updateBytes: 192,
    savedBytes: 120,
    afterOneUpdateSavedBytes: 183,
  });
  assert.equal(selectPair([await assess(shared, shared, mixed), lean]), lean);
  const together = { shared: 1 };
  const rejected = await assess(app, source, together);
  assert.match(rejected.savings.blockers.join(" "), /Fleet cost/);
  const winner = await assess(shared, shared, together);
  assert.equal(selectPair([rejected, winner]), winner);
});

test("unknown and unsafe fleet totals block ranking only where the cost matters", async () => {
  const source = image("source", 100, "original");
  const app = image("app", 80, "app");
  const meter = histories({});
  async function assess(hosts: object) {
    const costs = await layerCosts(
      meter,
      source,
      app,
      app,
      [],
      undefined,
      parseHosts(hosts),
    );
    return assessSavings(100, { savedBytes: 20, layerCosts: costs });
  }
  // Dev-only hosts have no app refresh, even with unavailable history.
  assert.deepEqual((await assess({ dev: 1 })).blockers, []);
  for (const hosts of [{ app: 1 }, { dev: Number.MAX_SAFE_INTEGER }]) {
    assert.match((await assess(hosts)).blockers.join(" "), /Unknown fleet/);
  }
});

// The second history entry is metadata and the last is a zero-byte layer.
// From sizes alone, the first two layers could total either 10 or 30 bytes.
function version(
  name: string,
  flags: unknown[] = [false, true, false, false, false],
  reverse = false,
) {
  const layers = ["base", "common", name, "workdir"];
  const config = Buffer.from(
    JSON.stringify({
      rootfs: {
        type: "layers",
        diff_ids: reverse ? [...layers].reverse() : layers,
      },
      history: flags.map((empty) =>
        empty === false ? {} : { empty_layer: empty },
      ),
    }),
  );
  const id = "sha256:" + createHash("sha256").update(config).digest("hex");
  return { ...image(id, 60, ...layers), config };
}
const ambiguous = async () => "0\n30\n20\n0\n10";

test("verified config distinguishes metadata from empty layers for pairs, updates and cached hosts", async () => {
  const old = version("v1");
  const next = version("v2");
  const reads: string[] = [];
  const meter = createLayerMeter(ambiguous, async (img: typeof old) => {
    reads.push(img.Id);
    return img.config;
  });
  const costs = await layerCosts(
    meter,
    old,
    next,
    old,
    [old],
    { updatedSource: next, updatedApp: old },
    { app: 1, dev: 0, shared: 1 },
  );
  assert.equal(costs.sourceAppSharedBytes, 30);
  assert.equal(costs.pairBytes, 90);
  assert.equal(costs.coInstalled.pairAdditionalBytes, 30);
  assert.equal(costs.update.sourceBytes, 30);
  assert.equal(costs.update.appBytes, 30);
  assert.equal(costs.fleet.sourceUpdateBytes, 60);
  assert.equal(costs.fleet.updateBytes, 0);
  assert.deepEqual(costs.warnings, []);
  const reverse = await layerCosts(meter, next, old, next);
  assert.equal(reverse.pairBytes, 90);
  assert.deepEqual(reads.sort(), [old.Id, next.Id].sort());
});

test("dev-only hosts skip refresh exports while standalone update costs remain available", async () => {
  const old = image("old", 60, "old", "lib", "payload", "dir");
  const next = version("next");
  const peer = version("peer");
  const reads: string[] = [];
  const meter = createLayerMeter(ambiguous, async (img: typeof peer) => {
    reads.push(img.Id);
    return img.config;
  });
  const update = { updatedSource: next, updatedApp: next };
  const price = (hosts: object) =>
    layerCosts(meter, old, old, old, [peer], update, parseHosts(hosts));
  const dev = await price({ dev: 1 });
  assert.equal(dev.fleet.sourceUpdateBytes, 0);
  assert.equal(dev.fleet.updateBytes, 0);
  assert.equal(dev.update.sourceBytes, 60);
  assert.equal(dev.update.appBytes, 60);
  assert.deepEqual(reads, []);
  const shared = await price({ shared: 1 });
  assert.equal(shared.fleet.sourceUpdateBytes, 30);
  assert.deepEqual(reads.sort(), [next.Id, peer.Id].sort());
});

test("definitive histories and unrelated chains never cause a configuration export", async () => {
  const old = version("v1");
  const next = version("v2");
  let calls = 0;
  const meter = createLayerMeter(
    async (...args: string[]) =>
      args.at(-1) === old.Id ? "0\n30\n20\n10" : ambiguous(),
    async () => {
      calls++;
    },
  );
  const costs = await layerCosts(meter, old, next, image("other", 60, "other"));
  assert.equal(costs.sourceAppSharedBytes, 30);
  assert.equal(costs.pairBytes, 120);
  assert.equal(calls, 0);
});

test("failed or inconsistent configuration evidence cannot supply a missing price", async () => {
  const old = version("v1");
  for (const bad of [
    { ...version("v2"), config: Buffer.from("{}") },
    version("v2", undefined, true),
    version("v2", [false, true, false, false]),
    version("v2", [false, "true", false, false, false]),
    version("v2", [true, false, false, false, false]),
    version("v2", [false, true, false, false, true]),
    // Both configurations validate individually but disagree on the prefix.
    version("v2", [false, false, false, false, true]),
  ]) {
    const calls: string[] = [];
    const meter = createLayerMeter(ambiguous, async (img: typeof old) => {
      calls.push(img.Id);
      return img.config;
    });
    for (const [a, b] of [
      [old, bad],
      [bad, old],
    ]) {
      const result = await layerCosts(meter, a, a, b);
      assert.equal(result.pairBytes, null);
      assert.equal(result.appDevSharedBytes, null);
    }
    assert.equal(calls.length, 2);
  }
});

test("a definitive peer cannot override contradictory verified layer sizes", async () => {
  const a = version("a");
  const b = version("b", [false, false, false, false, true]);
  const c = version("c", [false, false, false, false]);
  const reads: string[] = [];
  const read = createLayerMeter(
    async (...args: string[]) =>
      args.at(-1) === c.Id ? "0\n30\n20\n10" : ambiguous(),
    async (img: typeof a) => {
      reads.push(img.Id);
      return img.config;
    },
  );
  // The ambiguous pair needs both configs. C's history agrees only with A.
  const costs = await read([a, b, c], ({ additional }) => [
    additional([a, b]),
    additional([a, b, c]),
    additional([b, c]),
    additional([a, c]),
  ]);
  assert.deepEqual(costs, [null, null, null, 90]);
  assert.deepEqual(reads.sort(), [a.Id, b.Id].sort());
});

test("later candidate or deployment evidence invalidates an earlier selection", async () => {
  const source = image("source", 200, "original");
  const a = version("a");
  const b = version("b", [false, false, false, false, true]);
  const c = version("c", [false, false, false, false]);
  const byId = new Map([source, a, b, c].map((img) => [img.Id, img]));
  for (const apps of [[c, a], [a, c], [c]]) {
    const read = createLayerMeter(
      async (...args: string[]) => {
        if (args.at(-1) === source.Id) return "200";
        return args.at(-1) === c.Id ? "0\n30\n20\n10" : ambiguous();
      },
      async (img: typeof a) => img.config,
    );
    const prices = new Map(
      apps.map((app) => [
        { id: app.Id, dev: b.Id, compatible: true, savedBytes: 140 },
        candidatePricing(source, app, b),
      ]),
    );
    const service = {
      source: { id: source.Id, bytes: source.Size },
      coInstalled: [],
      candidates: [...prices.keys()],
      selected: null,
    };
    if (apps.length === 1) {
      // Retaining A in a second service requires pricing the dev set B+A.
      const retained = { source: { id: a.Id, bytes: a.Size }, candidates: [] };
      const result = await priceComparison(
        read,
        prices,
        [service, retained],
        byId,
        [[0, null]],
      );
      assert.equal(result.selected, null);
    } else await priceComparison(read, prices, [service], byId);
    assert.equal(service.selected, null);
    for (const candidate of service.candidates)
      assert.equal(Reflect.get(candidate, "layerCosts").pairBytes, null);
  }
});

test("cleanup failure stops pricing for all services", async () => {
  const failed = { cleanupFailed: true, selected: null };
  const previous = { selected: null };
  for (const services of [[failed], [previous, failed]]) {
    await priceComparison(
      () => assert.fail("Docker measurements started after cleanup failed"),
      new Map(),
      services,
      new Map(),
    );
    assert.ok(services.every((service) => service.selected === null));
  }
});

test("missing history or a failed export prevents further exports for that prefix", async () => {
  const old = version("v1");
  const next = version("v2");
  const reads: string[] = [];
  const meter = createLayerMeter(
    async (...args: string[]) => {
      if (args.at(-1) === old.Id) throw new Error("history unavailable");
      return ambiguous();
    },
    async (img: typeof old) => {
      reads.push(img.Id);
      if (img.Id === next.Id) throw new Error("export failed");
      return img.config;
    },
  );
  const missing = await layerCosts(meter, old, old, next);
  assert.equal(missing.pairBytes, null);
  assert.equal(reads.length, 0);

  const failed = await layerCosts(meter, next, next, version("v3"));
  assert.equal(failed.pairBytes, null);
  const later = version("v4");
  const retry = await layerCosts(meter, later, later, next);
  assert.equal(retry.pairBytes, null);
  assert.match(retry.warnings.join(" "), /export failed/);
  assert.deepEqual(reads, [next.Id]);
});

test("an unknown total skips otherwise recoverable exports in either image order", async () => {
  const app = image("app", 60, "runtime", "lib", "app", "dir");
  const missing = image("missing", 60, "runtime", "lib", "peer", "dir");
  const dev = version("dev");
  const peer = version("peer");
  const peers = [missing, peer];
  const images = [app, dev, ...peers];
  const reads: string[] = [];
  const read = createLayerMeter(
    async (...args: string[]) => {
      if (args.at(-1) === missing.Id) throw new Error("history unavailable");
      return ambiguous();
    },
    async (img: typeof dev) => {
      reads.push(img.Id);
      return img.config;
    },
  );
  const totals = await read(images, ({ additional }) => [
    additional([app, dev], peers),
    additional([dev, app], peers),
  ]);
  assert.deepEqual(totals, [null, null]);
  assert.deepEqual(reads, []);

  // The same exports still serve a separate, recoverable cost.
  const costs = await read(images, ({ additional }) => [
    additional([dev], peers),
    additional([dev, app], peers),
  ]);
  assert.deepEqual(costs, [30, null]);
  assert.deepEqual(reads.sort(), [dev.Id, peer.Id].sort());
});

test("separate services can first encounter ambiguity in the combined deployment", async () => {
  const apps = [version("one"), version("two")];
  const sources = [image("a", 100, "a"), image("b", 100, "b")];
  const byId = new Map([...apps, ...sources].map((img) => [img.Id, img]));
  const services = sources.map((source, i) => ({
    source: { id: source.Id },
    candidates: [{ id: apps[i]!.Id, dev: apps[i]!.Id, compatible: true }],
  }));
  const read = createLayerMeter(
    async (...args: string[]) =>
      args.at(-1)!.startsWith("sha256:") ? ambiguous() : "100",
    async (img: (typeof apps)[number]) => img.config,
  );
  const report = await read(byId.values(), (meter) =>
    selectDeployment(services, [[0, 0]], [], byId, meter),
  );
  assert.equal(report.selected.pairBytes, 90);
  assert.equal(report.selected.savings.pairSavedBytes, 110);
  assert.deepEqual(report.warnings, []);
});
