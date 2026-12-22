import { createHash } from "node:crypto";
import { pipeline } from "node:stream/promises";
import { createGzip } from "node:zlib";
import { readBlobs } from "./archive.mjs";
import { fleetCosts } from "./layers.mjs";

export async function measureTransfer(images, invokeDocker) {
  const ids = new Set();
  const wanted = new Map();
  for (const image of images) {
    ids.add(image.Id);
    if (!image.RootFS?.Layers?.length)
      throw new Error("Missing layer digests for " + image.Id);
    for (const digest of image.RootFS.Layers)
      wanted.set("blobs/sha256/" + digest.slice(7), digest);
  }

  const sizes = await readBlobs(
    invokeDocker,
    ids,
    wanted,
    async (digest, size, take) => {
      const hash = createHash("sha256");
      let bytes = 0;
      await pipeline(
        take(size, hash),
        createGzip({ level: 6 }),
        async (gzip) => {
          for await (const part of gzip) bytes += part.length;
        },
      );
      if ("sha256:" + hash.digest("hex") !== digest)
        throw new Error("Saved layer does not match " + digest);
      return bytes;
    },
  );
  if (sizes.size !== wanted.size)
    throw new Error("Docker save did not include all uncompressed layer blobs");

  // Registries reuse identical blobs even under different parent chains.
  const layers = (image) => image.RootFS.Layers;
  function additional(requested, installed = []) {
    const cached = new Set(installed.flatMap(layers));
    let total = 0;
    for (const digest of new Set(requested.flatMap(layers)))
      if (!cached.has(digest)) total += sizes.get(digest);
    return total;
  }
  return { additional };
}

// Attach the estimates after selection. A failed export cannot change a winner.
export async function addTransferCosts(report, byId, invokeDocker) {
  const method = "gzip-6";
  try {
    const { additional } = await measureTransfer(byId.values(), invokeDocker);
    const image = (id) => byId.get(id);

    function annotate(target, services) {
      const sources = services.map(({ source }) => image(source.id));
      const coInstalled = target.coInstalled.map(image);
      const updatedSources = services[0].source.update
        ? services.map(({ source }) => image(source.update))
        : null;
      target.transfer = {
        method,
        sourceBytes: additional(sources),
        sourceUpdateBytes:
          updatedSources && additional(updatedSources, sources),
        warnings: [],
      };

      for (const row of target.configurations ?? target.candidates) {
        const pairs = row.indexes
          ? row.indexes.map((index, i) =>
              index === null ? null : services[i].candidates[index],
            )
          : [row];
        if (pairs.some((pair) => pair && !pair.layerCosts)) continue;
        const apps = pairs.map((pair, i) =>
          pair ? image(pair.id) : sources[i],
        );
        const devs = pairs.map((pair, i) =>
          pair ? image(pair.dev) : sources[i],
        );
        const updatedApps =
          updatedSources &&
          pairs.map((pair, i) =>
            pair ? image(pair.layerCosts.update.app) : updatedSources[i],
          );
        row.transfer = {
          appBytes: additional(apps),
          devBytes: additional(devs),
          pairBytes: additional([...apps, ...devs]),
          appIncrementalBytes: additional(apps, [...sources, ...coInstalled]),
          updateBytes: updatedApps && additional(updatedApps, apps),
        };
        const hosts = row.layerCosts?.fleet?.hosts;
        if (hosts)
          row.transfer.fleet = fleetCosts(
            hosts,
            { additional, last: () => null },
            { coInstalled, sources, apps, devs, updatedSources, updatedApps },
          );
      }
    }

    for (const service of report.services ?? []) annotate(service, [service]);
    annotate(report, report.services ?? [report]);
  } catch (error) {
    report.transfer = { method, warnings: [error.message] };
  }
}
