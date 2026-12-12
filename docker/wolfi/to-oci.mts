// Convert a verified apko archive without changing any of the signed blobs.
import assert from "node:assert/strict";
import {
  lstatSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { readImage } from "./image.mts";

export async function convert(
  archive: string,
  verification: string,
  destination: string,
) {
  assert(
    !lstatSync(destination, { throwIfNoEntry: false }),
    "Destination already exists: " + destination,
  );
  const expected = JSON.parse(readFileSync(verification, "utf8"));
  const tmp = mkdtempSync(join(dirname(destination), ".oci-"));
  try {
    const { index, descriptor, layout, platform, configDigest } =
      await readImage(archive, tmp);
    assert.equal(
      descriptor.digest,
      expected.oci_manifest,
      "OCI manifest does not match verification.json",
    );
    assert.equal(
      platform,
      expected.platform,
      "OCI platform does not match verification.json",
    );
    assert.equal(
      configDigest,
      expected.config_digest,
      "Unexpected configuration digest",
    );
    writeFileSync(
      join(layout, "oci-layout"),
      '{"imageLayoutVersion":"1.0.0"}\n',
    );
    descriptor.annotations ??= {};
    descriptor.annotations["org.opencontainers.image.ref.name"] = "wolfi";
    writeFileSync(join(layout, "index.json"), JSON.stringify(index) + "\n");
    renameSync(layout, destination);
    return descriptor.digest;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  const [archive, verification, destination] = process.argv.slice(2);
  assert(
    archive && verification && destination && process.argv.length === 5,
    "Usage: to-oci.mts ARCHIVE VERIFICATION DESTINATION",
  );
  console.log(await convert(archive, verification, destination));
}
