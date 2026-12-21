import { preferredPair, scoreSavings } from "./layers.mjs";

export function selectDeployment(
  services,
  configurations,
  coInstalled,
  byId,
  { additional, last, warnings },
) {
  const sources = services.map(({ source }) => byId.get(source.id));
  const sourceBytes = additional(sources);
  const sourceAdditionalBytes = additional(sources, coInstalled);
  const retained = [...coInstalled, ...sources];
  const measured = Boolean(services[0].source.update);

  function refresh(images, pairs = []) {
    if (measured) {
      const updated = services.map(({ source }, i) =>
        byId.get(pairs[i] ? pairs[i].layerCosts.update.app : source.update),
      );
      return additional(updated, images);
    }
    // Without rebuilt images, assume each service changes its last nonempty
    // layer independently. We cannot infer which future layers will match.
    const estimates = images.map(last);
    return estimates.includes(null)
      ? null
      : estimates.reduce((sum, bytes) => sum + bytes, 0);
  }
  const sourceUpdateBytes = refresh(sources);

  function evaluate(indexes) {
    const pairs = indexes.map((index, i) =>
      index === null ? null : services[i].candidates[index],
    );
    const failed = pairs.findIndex((pair) => pair !== null && !pair.compatible);
    if (failed >= 0)
      return {
        indexes,
        compatible: false,
        error: `Service ${failed} candidate ${indexes[failed]} is incompatible`,
      };

    // A retained original still serves both roles. Recompute the union for
    // each configuration since even individually larger pairs can share layers.
    const apps = pairs.map((pair, i) =>
      pair ? byId.get(pair.id) : sources[i],
    );
    const devs = pairs.map((pair, i) =>
      pair ? byId.get(pair.dev) : sources[i],
    );
    const bytes = additional(apps);
    const savedBytes =
      sourceBytes === null || bytes === null ? null : sourceBytes - bytes;
    const pairBytes = additional([...apps, ...devs], coInstalled);
    const updateBytes = refresh(apps, pairs);
    return {
      indexes,
      compatible: true,
      bytes,
      devBytes: additional(devs),
      savedBytes,
      pairBytes,
      rollbackBytes: additional([...sources, ...apps, ...devs], coInstalled),
      updateBytes,
      layerCosts: { appIncrementalBytes: additional(apps, retained) },
      savings: scoreSavings(
        savedBytes,
        sourceAdditionalBytes,
        pairBytes,
        sourceUpdateBytes,
        updateBytes,
        measured,
      ),
    };
  }

  const results = configurations.map(evaluate);
  let selected = null;
  for (const result of results)
    if (preferredPair(result, selected)) selected = result;
  return {
    sourceBytes,
    sourceAdditionalBytes,
    sourceUpdateBytes,
    updateMode: measured ? "measured" : "estimated",
    configurations: results,
    selected,
    warnings,
  };
}
