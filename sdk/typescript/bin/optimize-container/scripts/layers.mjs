import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";

function sum(sizes) {
  return sizes.reduce((total, bytes) => total + bytes, 0);
}

async function measure(docker, image) {
  const history = await docker(
    "image",
    "history",
    "--no-trunc",
    "--human=false",
    "--format",
    "{{.Size}}",
    image.Id,
  );
  const sizes = history.trim().split(/\r?\n/).reverse().map(Number);
  const nonempty = sizes.filter((size) => size > 0);
  const layers = image.RootFS?.Layers?.length;
  if (
    !layers ||
    nonempty.length > layers ||
    sizes.length < layers ||
    sizes.some((size) => !Number.isSafeInteger(size) || size < 0) ||
    sum(sizes) !== image.Size
  )
    throw new Error("Layer history does not match inspected size or layers");

  return { sizes, nonempty: nonempty.length, last: nonempty.at(-1) };
}

// Docker reports history newest first. The config and our reversed sizes
// are oldest first. Only an explicit empty_layer skips a filesystem layer.
function layerSizes(image, sizes, raw) {
  if ("sha256:" + createHash("sha256").update(raw).digest("hex") !== image.Id)
    throw new Error("Image configuration digest mismatch");
  const { rootfs, history } = JSON.parse(raw.toString("utf8"));
  const layers = image.RootFS.Layers;
  if (
    rootfs?.type !== "layers" ||
    !Array.isArray(rootfs.diff_ids) ||
    rootfs.diff_ids.length !== layers.length ||
    !layers.every((id, i) => id === rootfs.diff_ids[i]) ||
    !Array.isArray(history) ||
    history.length !== sizes.length
  )
    throw new Error(
      "Image configuration disagrees with Docker layers or history",
    );
  const result = [];
  for (const [i, entry] of history.entries()) {
    if (
      !entry ||
      typeof entry !== "object" ||
      Array.isArray(entry) ||
      (entry.empty_layer !== undefined &&
        typeof entry.empty_layer !== "boolean") ||
      (entry.empty_layer && sizes[i] !== 0)
    )
      throw new Error("Invalid image configuration history");
    if (!entry.empty_layer) result.push(sizes[i]);
  }
  if (result.length !== layers.length || sum(result) !== image.Size)
    throw new Error("Image configuration does not match layer count or size");
  return result;
}

// Both metadata and filesystem layers (e.g. WORKDIR) can have size zero.
// Consider cuts where each side has at least as many history entries as
// filesystem layers, but no more nonempty entries than filesystem layers.
function prefixSizes(image, history, n) {
  const suffix = image.RootFS.Layers.length - n;
  if (!suffix) return new Set([image.Size]);
  if (!history?.sizes) return null;
  const possible = new Set();
  let bytes = 0;
  let nonempty = 0;
  for (let i = 0; i < history.sizes.length - suffix; i++) {
    bytes += history.sizes[i];
    if (history.sizes[i]) nonempty++;
    if (nonempty > n) break;
    if (i + 1 >= n && history.nonempty - nonempty <= suffix)
      possible.add(bytes);
  }
  return possible;
}

// Reusable chains are nested prefixes of this image. Only the longest
// prefix counts, even if several installed images contain the same layers.
function sharedBytes(image, installed, group, measurements, needed) {
  const layers = image.RootFS?.Layers;
  if (!layers?.length) return null;
  let longest = 0;
  for (const other of installed) {
    const theirs = other.RootFS?.Layers;
    if (!theirs?.length) return null;
    let n = 0;
    while (n < layers.length && layers[n] === theirs[n]) n++;
    longest = Math.max(longest, n);
  }
  if (!longest) return 0;
  // Every image in the group can resolve an ambiguous prefix, including
  // images we have not counted yet. The footprint must not depend on order.
  const prefix = layers.slice(0, longest);
  const matches = group.filter((other) =>
    prefix.every((layer, i) => other.RootFS?.Layers?.[i] === layer),
  );
  let common;
  let verified;
  for (const match of matches) {
    const history = measurements.get(match.Id);
    const sizes = prefixSizes(match, history, longest);
    if (sizes) common = common ? common.intersection(sizes) : sizes;
    // Another price may already have required this image's configuration.
    // Even a unique history estimate must agree with that evidence.
    if (history?.layers) {
      if (!verified) verified = history.layers.slice(0, longest);
      else if (!verified.every((size, i) => history.layers[i] === size))
        return null;
    }
  }
  const exact = verified && sum(verified);
  if (verified && !common?.has(exact)) return null;
  if (common?.size > 1 && needed) {
    // Every matching image needs a verified configuration. Don't export
    // any of them if a required history or earlier export failed.
    if (matches.some((match) => measurements.get(match.Id).warning))
      return null;
    const missing = matches.filter(
      (match) => !measurements.get(match.Id).layers,
    );
    for (const match of missing) needed.add(match);
    return missing.length ? undefined : exact;
  }
  if (common?.size !== 1) return null;
  const [bytes] = common;
  return matches.every((match) => bytes <= match.Size) ? bytes : null;
}

// Keep one snapshot per immutable ID for all pairs and configurations.
// A missing history prevents estimates, but needn't stop compatibility checks.
export function createLayerMeter(docker, readConfig) {
  const measurements = new Map();
  async function read(images, price = (meter) => meter) {
    const warnings = new Set();
    for (const image of images) {
      if (!measurements.has(image.Id)) {
        const history = await measure(docker, image).catch((error) => ({
          warning: image.Id + ": " + error.message,
        }));
        measurements.set(image.Id, history);
      }
      const { warning } = measurements.get(image.Id);
      if (warning) warnings.add(warning);
    }
    // Pricing also covers fleets and multi-service configurations. Only
    // export an image if an actual cost needs its ambiguous shared prefix.
    const pending = readConfig && new Map();
    function additional(requested, installed = []) {
      const present = [...installed];
      const group = [...installed, ...requested];
      const needed = pending && new Set();
      let total = 0;
      for (const image of requested) {
        if (present.some((other) => other.Id === image.Id)) continue;
        const shared = present.length
          ? sharedBytes(image, present, group, measurements, needed)
          : 0;
        // Undefined awaits configuration. Null makes this entire cost
        // unknown, so discard any exports needed only by this cost.
        if (shared === null) return null;
        if (shared !== undefined) total += image.Size - shared;
        present.push(image);
      }
      if (!Number.isSafeInteger(total)) return null;
      if (!needed?.size) return total;
      for (const image of needed) pending.set(image.Id, image);
      return null;
    }
    const last = (image) => measurements.get(image.Id)?.last ?? null;
    // Retry the pure cost calculation after resolving the requested IDs.
    // A short-circuited fleet cost may reveal another prefix on retry.
    for (;;) {
      const result = price({
        additional,
        last,
        warning: (image) => measurements.get(image.Id)?.warning,
        warnings: [...warnings],
      });
      if (!pending?.size) return result;
      for (const image of pending.values()) {
        const history = measurements.get(image.Id);
        try {
          history.layers = layerSizes(
            image,
            history.sizes,
            await readConfig(image),
          );
        } catch (error) {
          history.warning = image.Id + ": " + error.message;
          warnings.add(history.warning);
          // Reprice before exporting any peers this failure made unnecessary.
          break;
        }
      }
      pending.clear();
    }
  }
  return read;
}

export function parseHosts(value) {
  if (value === undefined) return;
  const roles = ["app", "dev", "shared"];
  const counts = { app: 0, dev: 0, shared: 0, ...value };
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).some((key) => !roles.includes(key)) ||
    Object.values(counts).some((n) => !Number.isSafeInteger(n) || n < 0) ||
    !Number.isSafeInteger(sum(Object.values(counts))) ||
    !(counts.app || counts.dev || counts.shared)
  )
    throw new Error(
      "Expected hosts to contain nonnegative integer app, dev or shared counts with a positive safe total",
    );
  return counts;
}

// With no rebuilds assume independent changes to the last nonempty layer
// of each service. A measured refresh can reuse layers between services.
export function refreshBytes(
  { additional, last },
  apps,
  updated,
  cached = apps,
) {
  if (updated) return additional(updated, cached);
  const estimates = apps.map(last);
  const bytes = sum(estimates);
  return !estimates.includes(null) && Number.isSafeInteger(bytes)
    ? bytes
    : null;
}

function savings(before, after) {
  return before == null || after == null ? null : before - after;
}

function withUpdate(bytes, update) {
  if (bytes == null || update == null) return null;
  return Number.isSafeInteger(bytes + update) ? bytes + update : null;
}

function hostTargets(app, dev) {
  return { app, dev, shared: [...app, ...dev] };
}

// Price each kind of host independently. Peers remain installed everywhere.
// A shared host retains dev during the app update. Only migration assumes
// that the original images are still cached alongside their replacements.
export function fleetCosts(
  hosts,
  meter,
  { coInstalled, sources, apps, devs, updatedSources, updatedApps },
) {
  const targets = hostTargets(apps, devs);
  function total(price) {
    let bytes = 0;
    for (const [role, count] of Object.entries(hosts)) {
      if (!count) continue;
      const cost = price(role);
      if (cost === null) return null;
      bytes += count * cost;
    }
    return Number.isSafeInteger(bytes) ? bytes : null;
  }
  const { additional } = meter;
  const retained = [...coInstalled, ...sources];
  const install = (cached) =>
    total((role) => additional(targets[role], cached));
  const original = additional(sources, coInstalled);
  const refresh =
    hosts.app || hosts.shared
      ? refreshBytes(meter, sources, updatedSources, retained)
      : 0;
  const sourceBytes = total(() => original);
  const sourceUpdateBytes = total((role) => (role === "dev" ? 0 : refresh));
  const bytes = install(coInstalled);
  const updateBytes = total((role) =>
    role === "dev"
      ? 0
      : refreshBytes(meter, apps, updatedApps, [
          ...coInstalled,
          ...targets[role],
        ]),
  );
  return {
    hosts,
    sourceBytes,
    bytes,
    sourceUpdateBytes,
    updateBytes,
    migrationBytes: install(retained),
    savedBytes: savings(sourceBytes, bytes),
    afterOneUpdateSavedBytes: savings(
      withUpdate(sourceBytes, sourceUpdateBytes),
      withUpdate(bytes, updateBytes),
    ),
  };
}

// These are uncompressed local bytes. The newest nonempty layer estimates
// update cost only when a rebuild changes that layer alone.
export function candidatePricing(
  source,
  app,
  dev,
  coInstalled = [],
  update,
  hosts,
) {
  const images = [source, app, dev, ...coInstalled];
  if (update) images.push(update.updatedSource, update.updatedApp);
  return { images, price };
  function price(
    meter,
    sourceUpdateBytes = update &&
      meter.additional([update.updatedSource], [source]),
  ) {
    const { additional, last, warning } = meter;
    const warnings = [...new Set(images.map(warning).filter(Boolean))];
    const incremental = additional([app], [source]);
    const pairBytes = additional([app, dev]);
    const costs = {
      sourceAppSharedBytes:
        incremental === null ? null : app.Size - incremental,
      appIncrementalBytes: incremental,
      appDevSharedBytes:
        pairBytes === null ? null : app.Size + dev.Size - pairBytes,
      pairBytes,
      sourceLastNonemptyLayerBytes: last(source),
      appLastNonemptyLayerBytes: last(app),
      warnings,
    };
    if (coInstalled.length) {
      costs.coInstalled = {
        sourceAdditionalBytes: additional([source], coInstalled),
        pairAdditionalBytes: additional([app, dev], coInstalled),
      };
      costs.appIncrementalBytes = additional([app], [...coInstalled, source]);
    }
    if (hosts)
      costs.fleet = fleetCosts(hosts, meter, {
        coInstalled,
        sources: [source],
        apps: [app],
        devs: [dev],
        updatedSources: update && [update.updatedSource],
        updatedApps: update && [update.updatedApp],
      });
    if (!update) return costs;
    const { updatedSource, updatedApp } = update;
    if (source.Id === updatedSource.Id || app.Id === updatedApp.Id)
      warnings.push(
        "An unchanged image ID contributes zero update bytes. Verify the intended change in both rebuilds.",
      );
    return {
      ...costs,
      update: {
        source: updatedSource.Id,
        app: updatedApp.Id,
        sourceBytes: sourceUpdateBytes,
        appBytes: additional([updatedApp], [app]),
      },
    };
  }
}

// Compare two alternatives to keeping the original, without adding storage
// to update traffic or assuming a particular mix of production and dev hosts.
export function assessSavings(sourceBytes, { savedBytes, layerCosts }) {
  const { pairBytes, update } = layerCosts;
  const { sourceAdditionalBytes, pairAdditionalBytes } =
    layerCosts.coInstalled ?? {
      sourceAdditionalBytes: sourceBytes,
      pairAdditionalBytes: pairBytes,
    };
  return scoreSavings(
    savedBytes,
    sourceAdditionalBytes,
    pairAdditionalBytes,
    update ? update.sourceBytes : layerCosts.sourceLastNonemptyLayerBytes,
    update ? update.appBytes : layerCosts.appLastNonemptyLayerBytes,
    Boolean(update),
    layerCosts.fleet,
  );
}

export function scoreSavings(
  savedBytes,
  sourceAdditionalBytes,
  pairAdditionalBytes,
  sourceUpdate,
  appUpdate,
  measured = false,
  fleet,
) {
  const pairSavedBytes = savings(sourceAdditionalBytes, pairAdditionalBytes);
  const unknownUpdate = sourceUpdate == null || appUpdate == null;
  const afterOneUpdateSavedBytes = unknownUpdate
    ? null
    : savings(withUpdate(savedBytes, sourceUpdate), appUpdate);
  const minimumSavedBytes =
    pairSavedBytes == null || afterOneUpdateSavedBytes == null
      ? null
      : Math.min(pairSavedBytes, afterOneUpdateSavedBytes);
  const blockers = [];
  if (savedBytes == null) blockers.push("Unknown production image savings");
  else if (savedBytes <= 0) blockers.push("No production image savings");
  if (fleet) {
    if (fleet.savedBytes == null || fleet.afterOneUpdateSavedBytes == null)
      blockers.push(
        "Unknown fleet cost or total exceeds the safe integer range",
      );
    else if (fleet.savedBytes < 0 || fleet.afterOneUpdateSavedBytes < 0)
      blockers.push(
        "Fleet cost exceeds the original before or after one update",
      );
  } else {
    if (pairSavedBytes == null) blockers.push("Unknown shared layer cost");
    else if (pairSavedBytes < 0)
      blockers.push("App and dev together exceed the original");
    if (
      unknownUpdate ||
      (savedBytes != null && afterOneUpdateSavedBytes == null)
    )
      blockers.push(
        measured ? "Unknown measured update cost" : "Unknown update cost",
      );
    else if (afterOneUpdateSavedBytes < 0)
      blockers.push(
        measured
          ? "One measured update outweighs app savings"
          : "One estimated update outweighs app savings",
      );
  }
  return {
    pairSavedBytes,
    afterOneUpdateSavedBytes,
    minimumSavedBytes,
    blockers,
  };
}

export function selectPair(candidates) {
  return bestPair(candidates, () => Infinity);
}

// Conservatively check missing tie-break costs. Keep the selected option's
// worst-case rank and use lower bounds for independent challenger costs.
export function hasUnpricedTie(candidates, selected, services = []) {
  if (!selected) return false;
  const cached = new Set([
    ...services.map(({ source }) => source.id),
    ...(services[0]?.coInstalled ?? []),
  ]);
  function targets(pair, cost) {
    const images = pair.indexes
      ? pair.indexes.map((index, i) => {
          const { source, candidates } = services[i];
          return index === null
            ? { id: source.id, dev: source.id, devBytes: source.bytes }
            : candidates[index];
        })
      : [pair];
    const dev = images.map((image) => image.dev);
    if (cost === "dev")
      return {
        key: new Set(dev),
        minimum: images.reduce(
          (max, img) => Math.max(max, img.devBytes ?? 0),
          0,
        ),
      };
    // Hosts start with the same cache. Count each distinct set of images
    // to install regardless of which roles request it.
    const hosts = pair.layerCosts.fleet?.hosts ?? { app: 1 };
    const roles = hostTargets(
      images.map((image) => image.id),
      dev,
    );
    const counts = new Map();
    for (const [role, count] of Object.entries(hosts)) {
      if (!count) continue;
      const ids = new Set(roles[role]).difference(cached);
      const key = JSON.stringify([...ids].sort());
      counts.set(key, (counts.get(key) ?? 0) + count);
    }
    return { key: counts, minimum: 0 };
  }
  const unpriced = {
    migration:
      migrationBytes(selected) == null && targets(selected, "migration"),
    dev: selected.devBytes == null && targets(selected, "dev"),
  };
  function optimistic(pair, cost) {
    const { key, minimum } = targets(pair, cost);
    return isDeepStrictEqual(key, unpriced[cost]?.key) ? Infinity : minimum;
  }
  return bestPair(candidates, optimistic) !== selected;
}

function migrationBytes({ layerCosts }) {
  return layerCosts.fleet
    ? layerCosts.fleet.migrationBytes
    : layerCosts.appIncrementalBytes;
}

// Compare against the best eligible minimum once. Pairwise tolerance can
// drift across a chain of near ties and make the outcome order-dependent.
function bestPair(candidates, missingCost) {
  let options = candidates.filter(
    (pair) => pair.compatible && !pair.savings.blockers.length,
  );
  if (!options.length) return null;
  if (!options[0].layerCosts.fleet) {
    const best = options.reduce(
      (max, pair) => Math.max(max, pair.savings.minimumSavedBytes),
      0,
    );
    options = options.filter(
      (pair) => pair.savings.minimumSavedBytes >= best - 1024,
    );
  }
  function rank(pair) {
    const { savings, layerCosts, bytes, devBytes } = pair;
    const { fleet } = layerCosts;
    return [
      fleet ? fleet.afterOneUpdateSavedBytes : savings.afterOneUpdateSavedBytes,
      fleet ? fleet.savedBytes : savings.pairSavedBytes,
      -(migrationBytes(pair) ?? missingCost(pair, "migration")),
      -bytes,
      -(devBytes ?? missingCost(pair, "dev")),
    ];
  }
  return options.reduce((current, candidate) => {
    const left = rank(candidate);
    const right = rank(current);
    for (let i = 0; i < left.length; i++) {
      if (left[i] !== right[i]) return left[i] > right[i] ? candidate : current;
    }
    return current;
  });
}
