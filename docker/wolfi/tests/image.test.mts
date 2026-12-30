import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempDisposableSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { convert } from "../to-oci.mts";

test("publish only verified OCI blobs and reject duplicate or tampered members", async () => {
  using temp = mkdtempDisposableSync(join(tmpdir(), "oci-"));
  const root = temp.path;
  const src = join(root, "image");
  mkdirSync(src);
  const output = join(root, "layout");
  const archive = join(root, "image.tar");
  const report = join(root, "verification.json");
  const platform = { architecture: "amd64", os: "linux" };
  function blob(data: string, name?: string) {
    const digest = "sha256:" + hash("sha256", data);
    writeFileSync(join(src, name ?? digest), data);
    return { digest, size: Buffer.byteLength(data) };
  }
  const layer = blob("verified layer", "layer");
  const config = blob(JSON.stringify(platform));
  const mediaType = "application/vnd.oci.image.manifest.v1+json";
  const manifest = blob(
    JSON.stringify({ schemaVersion: 2, mediaType, config, layers: [layer] }),
  );
  writeFileSync(
    join(src, "index.json"),
    JSON.stringify({
      schemaVersion: 2,
      mediaType: "application/vnd.oci.image.index.v1+json",
      manifests: [{ ...manifest, mediaType, platform }],
    }),
  );
  const tags = (...RepoTags: string[]) =>
    writeFileSync(
      join(src, "manifest.json"),
      JSON.stringify([{ Config: config.digest, Layers: ["layer"], RepoTags }]),
    );
  const expected = {
    platform: "linux/amd64",
    oci_manifest: manifest.digest,
    config_digest: config.digest,
  };
  writeFileSync(report, JSON.stringify(expected));
  const pack = (...extra: string[]) =>
    execFileSync("tar", [
      "-cf",
      archive,
      "-C",
      src,
      ...readdirSync(src),
      ...extra,
    ]);
  const publish = () => convert(archive, report, output);
  async function rejectsWithoutPublishing(error: RegExp) {
    await assert.rejects(publish(), error);
    assert(!existsSync(output));
  }
  tags("codex-security:wolfi-amd64", "unrelated:latest");
  pack();
  await rejectsWithoutPublishing(/single Docker tag/);
  tags("codex-security:wolfi-amd64");
  mkdirSync(join(src, "directory"));
  pack("directory", "directory");
  await rejectsWithoutPublishing(/duplicate/);
  pack("layer");
  await rejectsWithoutPublishing(/duplicate/);
  writeFileSync(join(src, "layer"), "tampered layer");
  pack();
  await rejectsWithoutPublishing(/descriptor/);
  writeFileSync(join(src, "layer"), "verified layer");
  pack();
  for (const [mismatch, error] of [
    [{ platform: "linux/arm64" }, /platform/],
    [{ oci_manifest: config.digest }, /manifest/],
    [{ config_digest: manifest.digest }, /configuration/],
  ] as const) {
    writeFileSync(report, JSON.stringify({ ...expected, ...mismatch }));
    await rejectsWithoutPublishing(error);
  }
  writeFileSync(report, JSON.stringify(expected));
  assert.equal(await publish(), manifest.digest);
  assert.equal(
    readFileSync(join(output, "blobs/sha256", layer.digest.slice(7)), "utf8"),
    "verified layer",
  );
  const index = JSON.parse(readFileSync(join(output, "index.json"), "utf8"));
  assert.equal(
    index.manifests[0].annotations["org.opencontainers.image.ref.name"],
    "wolfi",
  );
  await assert.rejects(publish(), /already exists/);
});
