import { createHash } from "node:crypto";
import { buffer } from "node:stream/consumers";
import { pipeline } from "node:stream/promises";
import { createGzip } from "node:zlib";
import { fleetCosts } from "./layers.mjs";

function tarNumber(header, start, end) {
  const octal = header
    .toString("latin1", start, end)
    .replace(/[\0 ]+$/, "")
    .trimStart();
  if (!/^[0-7]+$/.test(octal))
    throw new Error("Unsupported Docker archive header");
  return parseInt(octal, 8);
}

// Docker's classic image store emits uncompressed OCI blobs named by DiffID.
// Read the outer tar sequentially. Never unpack it or interpret layer contents.
async function gzipLayers(stream, wanted) {
  const reader = stream[Symbol.asyncIterator]();
  let chunk = Buffer.alloc(0);
  async function* take(length, hash) {
    while (length) {
      if (!chunk.length) {
        const next = await reader.next();
        if (next.done) throw new Error("Truncated Docker image archive");
        chunk = next.value;
      }
      const part = chunk.subarray(0, length);
      chunk = chunk.subarray(part.length);
      length -= part.length;
      hash?.update(part);
      yield part;
    }
  }

  const sizes = new Map();
  for (;;) {
    const header = await buffer(take(512));
    if (header.every((byte) => byte === 0)) {
      const end = await buffer(take(512));
      if (end.some((byte) => byte !== 0))
        throw new Error("Invalid Docker archive trailer");
      break;
    }
    const checksum = tarNumber(header, 148, 156);
    header.fill(32, 148, 156);
    if (header.reduce((sum, byte) => sum + byte, 0) !== checksum)
      throw new Error("Invalid Docker archive checksum");
    const name = header.toString("utf8", 0, 100).split("\0")[0];
    const size = tarNumber(header, 124, 136);
    const digest = wanted.get(name);
    if (digest && !sizes.has(digest)) {
      if (header[156] !== 48 && header[156] !== 0)
        throw new Error("Expected a regular layer blob");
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
      sizes.set(digest, bytes);
    } else {
      for await (const _ of take(size)) {
        // Skip configs, manifests and other unrequested entries.
      }
    }
    await buffer(take((512 - (size % 512)) % 512));
  }
  while (!(await reader.next()).done) {
    // Drain the tar end blocks so Docker can finish writing.
  }
  if (sizes.size !== wanted.size)
    throw new Error("Docker save did not include all uncompressed layer blobs");
  return sizes;
}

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

  const { stdout: sizes } = await invokeDocker(
    ["image", "save", ...ids],
    undefined,
    async (child, stream) => {
      try {
        return await gzipLayers(stream, wanted);
      } catch (error) {
        child.kill("SIGKILL");
        throw error;
      }
    },
  );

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
