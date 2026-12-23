import {
  assessSavings,
  fleetCosts,
  refreshBytes,
  selectPair,
  scoreSavings,
} from "./layers.mjs";

// A later pair or deployment can require a config that contradicts an
// earlier history estimate. Retry all prices against the same evidence.
export function priceComparison(
  measureLayers,
  prices,
  services,
  byId,
  configurations,
) {
  // Return the cleanup error and resource IDs without further Docker calls.
  if (services.at(-1).cleanupFailed) return;
  const images = configurations
    ? byId.values()
    : [...prices.values()].flatMap((pricing) => pricing.images);
  return measureLayers(images, (meter) => {
    for (const service of services) {
      for (const candidate of service.candidates) {
        const pricing = prices.get(candidate);
        if (!pricing) continue;
        candidate.layerCosts = pricing.price(meter);
        if (candidate.compatible)
          candidate.savings = assessSavings(service.source.bytes, candidate);
      }
      if (!service.error) service.selected = selectPair(service.candidates);
    }
    if (configurations)
      return selectDeployment(
        services,
        configurations,
        services[0].coInstalled.map((id) => byId.get(id)),
        byId,
        meter,
        services[0].hosts,
      );
  });
}

export function selectDeployment(
  services,
  configurations,
  coInstalled,
  byId,
  meter,
  hosts,
) {
  const { additional, warnings } = meter;
  const sources = services.map(({ source }) => byId.get(source.id));
  const sourceBytes = additional(sources);
  const sourceAdditionalBytes = additional(sources, coInstalled);
  const retained = [...coInstalled, ...sources];
  const measured = Boolean(services[0].source.update);

  function rebuilds(pairs = []) {
    if (measured)
      return services.map(({ source }, i) =>
        byId.get(pairs[i] ? pairs[i].layerCosts.update.app : source.update),
      );
  }
  const updatedSources = rebuilds();
  const sourceUpdateBytes = refreshBytes(meter, sources, updatedSources);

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
    const updatedApps = rebuilds(pairs);
    const updateBytes = refreshBytes(meter, apps, updatedApps);
    const layerCosts = { appIncrementalBytes: additional(apps, retained) };
    if (hosts)
      layerCosts.fleet = fleetCosts(hosts, meter, {
        coInstalled,
        sources,
        apps,
        devs,
        updatedSources,
        updatedApps,
      });
    return {
      indexes,
      compatible: true,
      bytes,
      devBytes: additional(devs),
      savedBytes,
      pairBytes,
      rollbackBytes: additional([...sources, ...apps, ...devs], coInstalled),
      updateBytes,
      layerCosts,
      savings: scoreSavings(
        savedBytes,
        sourceAdditionalBytes,
        pairBytes,
        sourceUpdateBytes,
        updateBytes,
        measured,
        layerCosts.fleet,
      ),
    };
  }

  const results = configurations.map(evaluate);
  return {
    sourceBytes,
    sourceAdditionalBytes,
    sourceUpdateBytes,
    updateMode: measured ? "measured" : "estimated",
    configurations: results,
    selected: selectPair(results),
    warnings,
  };
}
