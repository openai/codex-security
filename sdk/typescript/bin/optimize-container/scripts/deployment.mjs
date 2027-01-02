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
  if (services.some((service) => service.cleanupFailed)) return;
  const measured = services.filter(
    ({ source }) => source.update && !source.error,
  );
  const images = new Set(configurations ? byId.values() : []);
  for (const pricing of prices.values())
    for (const image of pricing.images) images.add(image);
  for (const { source } of measured) {
    images.add(byId.get(source.id));
    images.add(byId.get(source.update));
  }
  return measureLayers(images, (meter) => {
    // Keeping the original has a price even if no pair reached pricing.
    for (const service of measured) {
      service.sourceUpdateBytes = meter.additional(
        [byId.get(service.source.update)],
        [byId.get(service.source.id)],
      );
    }
    for (const service of services) {
      for (const candidate of service.candidates) {
        const pricing = prices.get(candidate);
        if (!pricing) continue;
        candidate.layerCosts = pricing.price(meter, service.sourceUpdateBytes);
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

// A retained original serves both roles and follows the source rebuild,
// whether the price is for local storage or registry transfer.
export function roleImages(byId, pairs, sources, updatedSources) {
  function images(id, originals) {
    return pairs.map((pair, i) => (pair ? byId.get(id(pair)) : originals[i]));
  }
  return {
    apps: images((pair) => pair.id, sources),
    devs: images((pair) => pair.dev, sources),
    updatedApps:
      updatedSources &&
      images((pair) => pair.layerCosts.update.app, updatedSources),
  };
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

  const updatedSources = measured
    ? services.map(({ source }) => byId.get(source.update))
    : undefined;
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

    // Even individually larger pairs can share layers across services.
    const roles = roleImages(byId, pairs, sources, updatedSources);
    const { apps, devs, updatedApps } = roles;
    const bytes = additional(apps);
    const savedBytes =
      sourceBytes === null || bytes === null ? null : sourceBytes - bytes;
    const pairBytes = additional([...apps, ...devs], coInstalled);
    const updateBytes = refreshBytes(meter, apps, updatedApps);
    const layerCosts = { appIncrementalBytes: additional(apps, retained) };
    if (hosts)
      layerCosts.fleet = fleetCosts(hosts, meter, {
        coInstalled,
        sources,
        updatedSources,
        ...roles,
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
