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

export async function readTar(
  file: string,
  compressed: boolean,
  visit: (entry: Entry) => void,
) {
  const tar = await resolveNpmTar();
  const parser = tar.t({ sync: true, strict: true, onReadEntry: visit });
  const digest = createHash("sha256");
  const source = createReadStream(file);
  const stream = compressed ? source.pipe(createGunzip()) : source;
  source.on("error", (error) => stream.destroy(error));
  try {
    for await (const chunk of stream) {
      digest.update(chunk);
      parser.write(chunk);
    }
    parser.end();
  } finally {
    source.destroy();
    stream.destroy();
  }
  return "sha256:" + digest.digest("hex");
}

export async function readImage(file: string, work: string) {
  const layout = join(work, "layout");
  const blobs = join(layout, "blobs/sha256");
  mkdirSync(blobs, { recursive: true });
  const members = new Map<
    string,
    { path: string; size: number; digest: string }
  >();
  const seen = new Set<string>();
  await readTar(file, false, (entry) => {
    assert(
      !seen.has(entry.path),
      "Archive contains duplicate member names: " + entry.path,
    );
    seen.add(entry.path);
    if (!regular(entry)) return;
    const path = join(work, String(seen.size));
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
  });
  function member(name: string) {
    const item = members.get(name);
    assert(item, "Expected a regular archive member: " + name);
    return item;
  }
  function blob(name: string, descriptor: Descriptor) {
    const item = member(name);
    assert.match(
      descriptor.digest,
      /^sha256:[0-9a-f]{64}$/,
      "Invalid blob digest",
    );
    assert.equal(item.size, descriptor.size, "Size mismatch: " + name);
    assert.equal(
      item.digest,
      descriptor.digest,
      "Blob does not match its descriptor: " + name,
    );
    const dest = join(blobs, descriptor.digest.slice(7));
    renameSync(item.path, dest);
    item.path = dest;
    return dest;
  }
  const json = (name: string, descriptor?: Descriptor) => {
    assert(
      member(name).size <= 32 * 1024 * 1024,
      "Oversized image metadata: " + name,
    );
    return JSON.parse(
      readFileSync(
        descriptor ? blob(name, descriptor) : member(name).path,
        "utf8",
      ),
    );
  };
  const index = json("index.json");
  assert(
    index.schemaVersion === 2 &&
      index.mediaType === "application/vnd.oci.image.index.v1+json" &&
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
  assert.equal(docker.length, 1, "Expected a single Docker image");
  const { Config, Layers, RepoTags } = docker[0];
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
  assert.equal(
    Layers.length,
    manifest.layers.length,
    "Docker and OCI layer counts disagree",
  );
  const layers: string[] = Layers.map((name: string, i: number) =>
    blob(name, manifest.layers[i]),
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
