import { createHash } from "node:crypto";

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
function sharedBytes(image, installed, group, measurements, resolve) {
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
  for (const match of matches) {
    const sizes = prefixSizes(match, measurements.get(match.Id), longest);
    if (sizes) common = common ? common.intersection(sizes) : sizes;
  }
  if (common?.size > 1) {
    // A size-only history can admit several cuts. Refine only these
    // ambiguous intersections, preserving any existing disagreements.
    const exact = matches.map((match) =>
      resolve(match, measurements.get(match.Id)),
    );
    if (exact.some((sizes) => !sizes)) return null;
    const shared = exact[0].slice(0, longest);
    if (!exact.every((sizes) => shared.every((size, i) => sizes[i] === size)))
      return null;
    const bytes = sum(shared);
    return common.has(bytes) ? bytes : null;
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
    const pending = new Map();
    function resolve(image, history) {
      if (!history?.sizes) return null;
      if (readConfig && history.layers === undefined)
        pending.set(image.Id, image);
      return history.layers;
    }
    function additional(requested, installed = []) {
      const present = [...installed];
      const group = [...installed, ...requested];
      let total = 0;
      for (const image of requested) {
        if (present.some((other) => other.Id === image.Id)) continue;
        const shared = present.length
          ? sharedBytes(image, present, group, measurements, resolve)
          : 0;
        if (shared === null) total = null;
        else if (total !== null) total += image.Size - shared;
        present.push(image);
      }
      return Number.isSafeInteger(total) ? total : null;
    }
    const last = (image) => measurements.get(image.Id)?.last ?? null;
    // Retry the pure cost calculation after resolving the requested IDs.
    // A short-circuited fleet cost may reveal another prefix on retry.
    for (;;) {
      const result = price({ additional, last, warnings: [...warnings] });
      if (!pending.size) return result;
      for (const image of pending.values()) {
        const history = measurements.get(image.Id);
        try {
          history.layers = layerSizes(
            image,
            history.sizes,
            await readConfig(image),
          );
        } catch (error) {
          history.layers = null;
          history.warning = image.Id + ": " + error.message;
          warnings.add(history.warning);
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

// Price each kind of host independently. Peers remain installed everywhere.
// A shared host retains dev during the app update. Only migration assumes
// that the original images are still cached alongside their replacements.
export function fleetCosts(
  hosts,
  meter,
  { coInstalled, sources, apps, devs, updatedSources, updatedApps },
) {
  const targets = { app: apps, dev: devs, shared: [...apps, ...devs] };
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
  const refresh = refreshBytes(meter, sources, updatedSources, retained);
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
export async function layerCosts(
  measureLayers,
  source,
  app,
  dev,
  coInstalled = [],
  update,
  hosts,
) {
  const images = [source, app, dev, ...coInstalled];
  if (update) images.push(update.updatedSource, update.updatedApp);
  return measureLayers(images, (meter) => {
    const { additional, last, warnings } = meter;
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
        sourceBytes: additional([updatedSource], [source]),
        appBytes: additional([updatedApp], [app]),
      },
    };
  });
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

// Compare against the best eligible minimum once. Pairwise tolerance can
// drift across a chain of near ties and make the outcome order-dependent.
export function selectPair(candidates) {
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
  function rank({ savings, layerCosts, bytes, devBytes }) {
    const { fleet } = layerCosts;
    const migration = fleet
      ? fleet.migrationBytes
      : layerCosts.appIncrementalBytes;
    return [
      fleet ? fleet.afterOneUpdateSavedBytes : savings.afterOneUpdateSavedBytes,
      fleet ? fleet.savedBytes : savings.pairSavedBytes,
      -(migration ?? Infinity),
      -bytes,
      -(devBytes ?? Infinity),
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
