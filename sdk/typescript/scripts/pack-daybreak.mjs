import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import {
  assertPublicPackageContents,
  MAX_EXPANDED_ASSET_BYTES,
} from "./package-public-content.mjs";
import { readTarArchive } from "./package-tar-entries.mjs";
import { releaseVersion } from "./release-automation.mjs";

const launcher = "./bin/codex-security.mjs";
const manifestPath = "package/package.json";
const readmePath = "package/README.md";

export function verifyDaybreak(archive, files, modes) {
  const packed = readTarArchive(
    gunzipSync(archive, { maxOutputLength: MAX_EXPANDED_ASSET_BYTES }),
  );
  assert(packed.matchesNpm, "Daybreak tarball differs from the npm inventory.");
  assert.deepEqual(
    packed.modes,
    modes,
    "Daybreak changed package paths or modes.",
  );
  for (const [path, contents] of files) {
    assert(
      packed.files.get(path)?.equals(contents),
      `Unexpected Daybreak payload for ${path}.`,
    );
  }
  assertPublicPackageContents(packed.files, Buffer.concat(packed.metadata));
}

// Reuse the private directory and inventory validated by check-package.
export function packDaybreak(root, files, modes, destination) {
  const manifest = JSON.parse(files.get(manifestPath));
  const version = releaseVersion(manifest);
  assert.deepEqual(manifest.bin, { "codex-security": launcher, cs: launcher });
  manifest.name = "@openai/daybreak";
  manifest.description = "TypeScript SDK and CLI for Daybreak";
  manifest.bin = { daybreak: launcher };

  const readme = new URL("../daybreak/README.md", import.meta.url);
  assert(lstatSync(readme).isFile(), "Expected a regular Daybreak README.");
  for (const [path, bytes] of [
    [manifestPath, Buffer.from(JSON.stringify(manifest, null, 2))],
    [readmePath, readFileSync(readme)],
  ]) {
    writeFileSync(join(root, path), bytes);
    files.set(path, bytes);
  }
  execFileSync(
    "pnpm",
    [
      "--dir",
      join(root, "package"),
      "--config.ignore-scripts=true",
      "pack",
      "--pack-destination",
      root,
    ],
    { stdio: ["ignore", "ignore", "inherit"] },
  );

  const name = `openai-daybreak-${version}.tgz`;
  const archive = readFileSync(join(root, name));
  verifyDaybreak(archive, files, modes);
  mkdirSync(destination, { recursive: true });
  assert(
    lstatSync(destination).isDirectory(),
    "Expected a real output directory.",
  );
  const output = join(destination, name);
  writeFileSync(output, archive, { flag: "wx" });
  console.log(output);
  return { output, archive };
}
