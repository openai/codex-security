import assert from "node:assert/strict";
import { test } from "bun:test";
import {
  assessSavings,
  layerCosts,
  measureLayers,
  preferredPair,
  scoreSavings,
} from "../bin/optimize-container/scripts/layers.mjs";

function image(Id: string, Size: number, ...Layers: string[]) {
  return { Id, Size, RootFS: { Layers } };
}

test("deduplicates only common parent chains and skips history metadata", async () => {
  const source = image("source", 100, "base", "tools", "payload");
  const app = image("app", 75, "base", "runtime", "payload");
  const dev = image("dev", 80, "base", "runtime", "shell");
  const histories = new Map([
    ["source", "0\n5\n45\n0\n50"],
    ["app", "5\n20\n0\n50"],
    ["dev", "10\n20\n50"],
  ]);
  async function docker(...args: string[]) {
    assert.ok(args.includes("--human=false"));
    return histories.get(args.at(-1)!);
  }
  assert.deepEqual(await layerCosts(docker, source, app, dev), {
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
  const result = await layerCosts(
    async (...args: string[]) => {
      calls.push(args.at(-1)!);
      return args.at(-1) === "source" ? "60\n40" : "0\n0\n97";
    },
    source,
    app,
    app,
  );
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
  const result = await layerCosts(
    async (...args: string[]) =>
      args.at(-1) === "first" ? "0\n5\n0\n0\n100" : "0\n7\n0\n0\n100",
    first,
    first,
    second,
  );
  assert.equal(result.appDevSharedBytes, 100);
  assert.equal(result.pairBytes, 112);
});

test("ambiguous, unavailable or inconsistent history leaves estimates unknown", async () => {
  const source = image("source", 10, "base", "empty", "a");
  const app = image("app", 9, "base", "empty", "b");
  const dev = image("dev", 11, "base", "empty", "c");
  const result = await layerCosts(
    async (...args: string[]) => {
      if (args.at(-1) === "source") throw new Error("history unavailable");
      // The zero-byte filesystem layer could fall before or after the 9.
      return args.at(-1) === "app" ? "0\n9\n0\n0" : "4\n0\n5";
    },
    source,
    app,
    dev,
  );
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
  const costs = await layerCosts(
    async (...args: string[]) => (args.at(-1) === "source" ? "100" : "30\n50"),
    source,
    app,
    app,
  );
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
    assert.equal(preferredPair(candidate, null), false);
  // A smaller app that breaks even on both scenarios is still useful.
  assert.ok(preferredPair(pair(80, 100, 30), null));
});

test("both sharing and update size can independently reverse the app size ranking", () => {
  const balanced = pair(80, 90, 20);
  assert.equal(balanced.savings.minimumSavedBytes, 10);
  for (const smaller of [pair(70, 95, 10), pair(70, 85, 35)]) {
    assert.ok(preferredPair(smaller, null));
    assert.ok(preferredPair(balanced, smaller));
    assert.ok(!preferredPair(smaller, balanced));
  }
});

test("break ties with the other saving, cached migration cost, then image sizes and plan order", () => {
  const first = pair(80, 90, 20, 5);
  const better = pair(80, 90, 15, 10);
  assert.ok(preferredPair(better, first));
  assert.ok(preferredPair(first, pair(80, 90, 20, 10)));
  assert.ok(preferredPair(first, pair(80, 90, 20, null)));
  assert.ok(preferredPair(pair(75, 90, 25, 5), first));
  assert.ok(preferredPair({ ...first, devBytes: 75 }, first));
  assert.ok(!preferredPair({ ...first }, first));
});

test("a cached toolchain changes the winner without double-counting nested prefixes", async () => {
  const source = image("source", 100, "old", "code");
  const app = image("app", 60, "base", "payload");
  const integrated = image("integrated", 80, "base", "payload", "tools");
  const independent = image("independent", 80, "base", "tools", "payload");
  const sibling = image("sibling", 85, "base", "tools", "other");
  const base = image("base", 50, "base");
  const histories = new Map([
    ["source", "10\n90"],
    ["app", "10\n50"],
    ["integrated", "20\n10\n50"],
    ["independent", "10\n20\n50"],
    ["sibling", "15\n20\n50"],
    ["base", "50"],
  ]);
  const docker = async (...args: string[]) => histories.get(args.at(-1)!);
  async function assess(
    dev: ReturnType<typeof image>,
    peers: ReturnType<typeof image>[],
  ) {
    const costs = await layerCosts(docker, source, app, dev, peers);
    return {
      ...pair(60, costs.pairBytes, 10),
      layerCosts: costs,
      savings: assessSavings(100, { savedBytes: 40, layerCosts: costs }),
    };
  }
  assert.ok(
    preferredPair(await assess(integrated, []), await assess(independent, [])),
  );
  const peers = [sibling, base, base];
  const shared = await assess(independent, peers);
  assert.equal(shared.savings.pairSavedBytes, 80);
  assert.equal(shared.savings.afterOneUpdateSavedBytes, 40);
  assert.equal(shared.layerCosts.appIncrementalBytes, 10);
  assert.ok(preferredPair(shared, await assess(integrated, peers)));
  // The source may also share a large prefix with an installed image.
  const retained = await assess(integrated, [image("old", 90, "old")]);
  assert.equal(retained.savings.pairSavedBytes, -70);
  assert.ok(!preferredPair(retained, null));
});

test("a tiny notice layer cannot hide the measured cost of replacing the app", async () => {
  const source = image("source", 100, "base", "v1", "notice");
  const updatedSource = image("source2", 101, "base", "v2", "notice");
  const app = image("app", 80, "flat-v1", "notice");
  const updatedApp = image("app2", 81, "flat-v2", "notice");
  const history = new Map([
    ["source", "1\n9\n90"],
    ["source2", "1\n10\n90"],
    ["app", "1\n79"],
    ["app2", "1\n80"],
  ]);
  const costs = await layerCosts(
    async (...args: string[]) => history.get(args.at(-1)!),
    source,
    app,
    app,
    [updatedApp],
    { updatedSource, updatedApp },
  );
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
  assert.ok(!preferredPair({ ...pair(80, 80, 1), savings }, null));
});

test("ambiguous measured refresh cannot fall back to a passing estimate", async () => {
  const source = image("source", 100, "source");
  const app = image("app", 81, "base", "v1", "notice");
  const updatedApp = image("app2", 81, "base", "v2", "notice");
  const docker = async (...args: string[]) => {
    if (args.at(-1) === "source") return "100";
    if (args.at(-1) === "base") return "80";
    return "0\n1\n80\n0";
  };
  const costs = await layerCosts(docker, source, app, app, [], {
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
  const { additional } = await measureLayers(docker, [app, updatedApp, base]);
  assert.equal(additional([app, updatedApp]), null);
  assert.equal(additional([app, updatedApp, base]), 82);
  assert.equal(additional([base, updatedApp, app]), 82);
});

test("joint rollout and rollback count each chain once above the actual cache", async () => {
  const previous = image("previous", 80, "base", "tools", "old");
  const current = image("current", 82, "base", "tools", "new");
  const alias = image("alias", 82, "base", "tools", "new");
  const sibling = image("sibling", 55, "base", "other");
  const histories = new Map([
    ["previous", "10\n20\n50"],
    ["current", "12\n20\n50"],
    ["alias", "12\n20\n50"],
    ["sibling", "5\n50"],
  ]);
  const { additional } = await measureLayers(
    async (...args: string[]) => histories.get(args.at(-1)!),
    [previous, current, alias, sibling],
  );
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
  assert.ok(preferredPair(known, unknown));
  assert.ok(!preferredPair(unknown, known));
});
