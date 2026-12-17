import assert from "node:assert/strict";
import { lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { isMain } from "./is-main.mjs";
import { assertExpectedGitHead } from "./package-provenance.mjs";
import {
  assertPublicPackageContents,
  MAX_EXPANDED_ASSET_BYTES,
} from "./package-public-content.mjs";
import { resolveNpmTar } from "./package-smoke-npm.mjs";
import { readTarArchive } from "./package-tar-entries.mjs";
import { releaseVersion } from "./release-automation.mjs";

const { Header } = await resolveNpmTar();
const block = 512;
const manifestPath = "package/package.json";
const readmePath = "package/README.md";
const launcher = "./bin/codex-security.mjs";

// readTarArchive returns slices of the original tar. Copy all other records
// verbatim, including long paths and executable modes. Only npm's tar encoder
// needs to regenerate headers for the two files whose sizes change.
function replaceFiles(bytes, files, replacements) {
  const parts = [];
  let cursor = 0;
  for (const [path, original] of files) {
    const contents = replacements.get(path);
    if (!contents) continue;
    const start = original.byteOffset - bytes.byteOffset;
    const header = new Header(bytes, start - block);
    header.size = contents.length;
    const encoded = Buffer.alloc(block);
    header.encode(encoded);
    parts.push(
      bytes.subarray(cursor, start - block),
      encoded,
      contents,
      Buffer.alloc((block - (contents.length % block)) % block),
    );
    cursor = start + Math.ceil(original.length / block) * block;
  }
  return Buffer.concat([...parts, bytes.subarray(cursor)]);
}

/**
 * @param {Buffer} archive
 * @param {Buffer} readme
 * @param {string} [expectedGitHead]
 */
export function daybreakArchive(archive, readme, expectedGitHead) {
  const bytes = gunzipSync(archive, {
    maxOutputLength: MAX_EXPANDED_ASSET_BYTES,
  });
  const { entries, files, matchesNpm, metadata } = readTarArchive(bytes);
  assert(matchesNpm, "npm tarball contents differ from the npm inventory.");
  for (const { path } of entries) {
    if (
      !path.startsWith("package/") ||
      path.includes("\\") ||
      /\/\.{1,2}(?:\/|$)/u.test(path)
    ) {
      throw new Error("Unexpected npm package path.");
    }
  }
  assertPublicPackageContents(files, Buffer.concat(metadata));
  assert(files.has(readmePath), "Missing npm README.");
  assert(files.has(manifestPath), "Missing npm manifest.");
  const manifest = JSON.parse(files.get(manifestPath).toString("utf8"));
  const version = releaseVersion(manifest);
  assertExpectedGitHead(manifest, expectedGitHead);
  assert.equal(manifest.license, "Apache-2.0");
  assert.deepEqual(manifest.bin, { "codex-security": launcher, cs: launcher });
  const daybreak = {
    ...manifest,
    name: "@openai/daybreak",
    description: "TypeScript SDK and CLI for Daybreak",
    bin: { daybreak: launcher },
  };
  const replacements = new Map([
    [manifestPath, Buffer.from(JSON.stringify(daybreak, null, 2) + "\n")],
    [readmePath, readme],
  ]);
  const updated = replaceFiles(bytes, files, replacements);
  assert(
    updated.length <= MAX_EXPANDED_ASSET_BYTES,
    "Expanded npm tarball is too large.",
  );
  const result = readTarArchive(updated);
  assert(result.matchesNpm, "Daybreak tarball differs from the npm inventory.");
  assert.equal(result.files.size, files.size);
  for (const [path, contents] of files) {
    assert(
      result.files.get(path)?.equals(replacements.get(path) ?? contents),
      `Unexpected Daybreak payload for ${path}.`,
    );
  }
  assertPublicPackageContents(result.files, Buffer.concat(result.metadata));
  return { version, tarball: gzipSync(updated) };
}

if (isMain(import.meta.url)) {
  const [archive, destination] = process.argv.slice(2);
  if (!archive || !destination || process.argv.length !== 4) {
    throw new Error(
      "Usage: node scripts/pack-daybreak.mjs <codex-security.tgz> <destination-directory>",
    );
  }
  const readme = new URL("../daybreak/README.md", import.meta.url);
  assert(lstatSync(archive).isFile(), "Expected a regular npm tarball.");
  assert(lstatSync(readme).isFile(), "Expected a regular Daybreak README.");
  const { version, tarball } = daybreakArchive(
    readFileSync(archive),
    readFileSync(readme),
    process.env.CODEX_SECURITY_EXPECTED_GIT_HEAD,
  );
  mkdirSync(destination, { recursive: true });
  assert(
    lstatSync(destination).isDirectory(),
    "Expected a real output directory.",
  );
  const output = join(destination, `openai-daybreak-${version}.tgz`);
  writeFileSync(output, tarball, { flag: "wx" });
  console.log(output);
}
