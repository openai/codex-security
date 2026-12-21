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
function sharedBytes(image, installed, group, measurements) {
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
  if (common?.size !== 1) return null;
  const [bytes] = common;
  return matches.every((match) => bytes <= match.Size) ? bytes : null;
}

// Keep one snapshot per immutable ID for all pairs and configurations.
// A missing history prevents estimates, but needn't stop compatibility checks.
export function createLayerMeter(docker) {
  const measurements = new Map();
  async function read(images) {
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
    return { additional, last, warnings: [...warnings] };
  }
  function additional(requested, installed = []) {
    const present = [...installed];
    const group = [...installed, ...requested];
    let total = 0;
    for (const image of requested) {
      if (present.some((other) => other.Id === image.Id)) continue;
      const shared = present.length
        ? sharedBytes(image, present, group, measurements)
        : 0;
      if (shared === null) return null;
      total += image.Size - shared;
      present.push(image);
    }
    return total;
  }
  const last = (image) => measurements.get(image.Id)?.last ?? null;
  return read;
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
) {
  const images = [source, app, dev, ...coInstalled];
  if (update) images.push(update.updatedSource, update.updatedApp);
  const { additional, last, warnings } = await measureLayers(images);
  const incremental = additional([app], [source]);
  const pairBytes = additional([app, dev]);
  const costs = {
    sourceAppSharedBytes: incremental === null ? null : app.Size - incremental,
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
  );
}

export function scoreSavings(
  savedBytes,
  sourceAdditionalBytes,
  pairAdditionalBytes,
  sourceUpdate,
  appUpdate,
  measured = false,
) {
  const pairSavedBytes =
    sourceAdditionalBytes == null || pairAdditionalBytes == null
      ? null
      : sourceAdditionalBytes - pairAdditionalBytes;
  const unknownUpdate = sourceUpdate == null || appUpdate == null;
  const afterOneUpdateSavedBytes =
    savedBytes == null || unknownUpdate
      ? null
      : savedBytes + sourceUpdate - appUpdate;
  const minimumSavedBytes =
    pairSavedBytes == null || afterOneUpdateSavedBytes == null
      ? null
      : Math.min(pairSavedBytes, afterOneUpdateSavedBytes);
  const blockers = [];
  if (savedBytes == null) blockers.push("Unknown production image savings");
  else if (savedBytes <= 0) blockers.push("No production image savings");
  if (pairSavedBytes == null) blockers.push("Unknown shared layer cost");
  else if (pairSavedBytes < 0)
    blockers.push("App and dev together exceed the original");
  if (unknownUpdate)
    blockers.push(
      measured ? "Unknown measured update cost" : "Unknown update cost",
    );
  else if (afterOneUpdateSavedBytes < 0)
    blockers.push(
      measured
        ? "One measured update outweighs app savings"
        : "One estimated update outweighs app savings",
    );
  return {
    pairSavedBytes,
    afterOneUpdateSavedBytes,
    minimumSavedBytes,
    blockers,
  };
}

export function preferredPair(candidate, current) {
  if (!candidate.compatible || candidate.savings.blockers.length) return false;
  if (!current) return true;

  // Maximize the smaller saving first, then the other. For equal outcomes
  // favor the cheaper migration from a cached source, then smaller images.
  function rank({ savings, layerCosts, bytes, devBytes }) {
    return [
      savings.minimumSavedBytes,
      Math.max(savings.pairSavedBytes, savings.afterOneUpdateSavedBytes),
      -(layerCosts.appIncrementalBytes ?? Infinity),
      -bytes,
      -(devBytes ?? Infinity),
    ];
  }
  const left = rank(candidate);
  const right = rank(current);
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return left[i] > right[i];
  }
  return false;
}
