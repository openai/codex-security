// Read apko's Docker/OCI archive with npm's tar reader. Never extract a
// pathname supplied by an archive. Only verified descriptors enter the layout.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  createReadStream,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";
import { resolveNpmTar } from "../../sdk/typescript/scripts/package-smoke-npm.mjs";

type Descriptor = { digest: string; size: number; mediaType: string };
interface ImageDescriptor extends Descriptor {
  platform: { os: string; architecture: string };
  annotations?: Record<string, string>;
}
interface Entry {
  path: string;
  type: string;
  uid: number;
  gid: number;
  mode: number;
  size: number;
  on(event: "data", callback: (chunk: Buffer) => void): void;
  on(event: "end", callback: () => void): void;
}

export const regular = (entry: Entry) =>
  entry.type === "File" || entry.type === "OldFile";
export function collect(entry: Entry, callback: (data: Buffer) => void) {
  assert(
    entry.size <= 32 * 1024 * 1024,
    "Oversized image metadata: " + entry.path,
  );
  const chunks: Buffer[] = [];
  entry.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
  entry.on("end", () => callback(Buffer.concat(chunks)));
}

export async function readLayer(file: string, visit: (entry: Entry) => void) {
  const tar = await resolveNpmTar();
  const parser = tar.t({ sync: true, strict: true, onentry: visit });
  const digest = createHash("sha256");
  await pipeline(createReadStream(file), createGunzip(), async (chunks) => {
    for await (const chunk of chunks) {
      digest.update(chunk);
      parser.write(chunk);
    }
    parser.end();
  });
  return "sha256:" + digest.digest("hex");
}

export async function readImage(file: string, work: string) {
  const layout = join(work, "layout");
  const blobs = join(layout, "blobs/sha256");
  mkdirSync(blobs, { recursive: true });
  const members = new Map<
    string,
    { path: string; size: number; digest: string } | null
  >();
  const tar = await resolveNpmTar();
  tar.t({
    file,
    sync: true,
    strict: true,
    onentry(entry: Entry) {
      assert(
        !members.has(entry.path),
        "Archive contains duplicate member names: " + entry.path,
      );
      // Reserve every name, including nonregular entries, before reading any data.
      members.set(entry.path, null);
      if (!regular(entry)) return;
      const path = join(work, String(members.size));
      const digest = createHash("sha256");
      writeFileSync(path, "", { flag: "wx" });
      let size = 0;
      entry.on("data", (chunk) => {
        size += chunk.length;
        digest.update(chunk);
        appendFileSync(path, chunk);
      });
      entry.on("end", () => {
        assert.equal(size, entry.size, "Size mismatch: " + entry.path);
        members.set(entry.path, {
          path,
          size,
          digest: "sha256:" + digest.digest("hex"),
        });
      });
    },
  });
  function member(name: string, descriptor?: Descriptor) {
    const item = members.get(name);
    assert(item, "Expected a regular archive member: " + name);
    if (descriptor === undefined) return item;
    assert(descriptor, "Missing descriptor for " + name);
    assert.equal(item.size, descriptor.size, "Size mismatch: " + name);
    assert.equal(
      item.digest,
      descriptor.digest,
      "Blob does not match its descriptor: " + name,
    );
    // Always derive the destination from our own SHA-256 computation.
    const dest = join(blobs, item.digest.slice(7));
    renameSync(item.path, dest);
    item.path = dest;
    return item;
  }
  const json = (name: string, descriptor?: Descriptor) => {
    const { size, path } = member(name, descriptor);
    assert(size <= 32 * 1024 * 1024, "Oversized image metadata: " + name);
    return JSON.parse(readFileSync(path, "utf8"));
  };
  const index = json("index.json");
  assert(
    index.schemaVersion === 2 &&
      index.mediaType === "application/vnd.oci.image.index.v1+json" &&
      Array.isArray(index.manifests) &&
      index.manifests.length === 1,
    "Expected a single OCI image",
  );
  const descriptor: ImageDescriptor = index.manifests[0];
  assert.equal(
    descriptor.mediaType,
    "application/vnd.oci.image.manifest.v1+json",
  );
  const manifest = json(descriptor.digest, descriptor);
  assert(
    manifest.schemaVersion === 2 && manifest.mediaType === descriptor.mediaType,
    "Unexpected OCI manifest",
  );
  const docker = json("manifest.json");
  assert(
    Array.isArray(docker) && docker.length === 1,
    "Expected a single Docker image",
  );
  const { Config, Layers, RepoTags } = docker[0];
  // docker load installs every listed tag, including ones the caller never inspected.
  if (RepoTags !== undefined)
    assert(
      Array.isArray(RepoTags) &&
        RepoTags.length === 1 &&
        typeof RepoTags[0] === "string",
      "Expected a single Docker tag",
    );
  assert.equal(
    Config,
    manifest.config.digest,
    "Docker and OCI configuration disagree",
  );
  const config = json(Config, manifest.config);
  const { os, architecture } = descriptor.platform;
  assert(
    config.os === os && config.architecture === architecture,
    "OCI config and platform descriptor disagree",
  );
  assert(
    Array.isArray(Layers) &&
      Array.isArray(manifest.layers) &&
      Layers.length === manifest.layers.length,
    "Docker and OCI layer counts disagree",
  );
  const layers: string[] = Layers.map(
    (name: string, i: number) => member(name, manifest.layers[i]).path,
  );
  return {
    index,
    descriptor,
    layout,
    config,
    layers,
    configDigest: Config,
    tag: RepoTags?.[0],
    platform: os + "/" + architecture,
  };
}
