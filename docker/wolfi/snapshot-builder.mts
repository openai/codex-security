// Stage the locked APKs for a network-isolated Melange build.
import assert from "node:assert/strict";
import { hash } from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  mkdtempDisposableSync,
  readFileSync,
  readdirSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

const arch = "x86_64";
export const wolfi = "https://packages.wolfi.dev/os";
type Download = (url: string, options: RequestInit) => Promise<Response>;
type Part = { range: string; checksum: string };
export interface Apk {
  name: string;
  version: string;
  architecture: string;
  url: string;
  signature: Part;
  control: Part;
  data: Part;
}

export function apkFilename(
  { name, version, url, architecture }: Apk,
  repository = wolfi,
) {
  const filename = `${name}-${version}.apk`;
  assert(
    [name, version].every(
      (value) =>
        typeof value === "string" &&
        /^[a-zA-Z0-9][a-zA-Z0-9.+_~-]*$/.test(value),
    ),
    "Invalid package name or version: " + filename,
  );
  assert(
    architecture === arch && url === `${repository}/${arch}/${filename}`,
    "Unexpected package source or architecture: " + filename,
  );
  return filename;
}

async function downloadPackage(
  url: string,
  filename: string,
  size: number,
  download: Download,
) {
  // No redirects or bytes outside the authenticated ranges, even on a mirror.
  const response = await download(url, {
    redirect: "error",
    signal: AbortSignal.timeout(60_000),
  });
  assert(response.status === 200 && response.body, "Download failed: " + url);
  const bytes = Buffer.allocUnsafe(size);
  let offset = 0;
  for await (const chunk of response.body) {
    assert(
      offset + chunk.length <= size,
      filename + ": bytes beyond locked ranges",
    );
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  assert.equal(offset, size, filename + ": incomplete package");
  return bytes;
}

async function stagePackage(
  pkg: Apk,
  directory: string,
  source: string | Download,
) {
  const { url } = pkg;
  const filename = apkFilename(pkg);
  let size = 0;
  const ranges = [];
  for (const part of ["signature", "control", "data"] as const) {
    const { range, checksum } = pkg[part];
    if (part === "signature" && range === "" && checksum === "") continue;
    const match = /^bytes=([0-9]+)-([0-9]+)$/.exec(range);
    const end = Number(match?.[2]) + 1;
    assert(
      match &&
        Number(match[1]) === size &&
        Number.isSafeInteger(end) &&
        end > size,
      `${filename}: invalid ${part} range ${range}`,
    );
    ranges.push({ part, start: size, end, checksum });
    size = end;
  }
  const input =
    typeof source === "string"
      ? join(
          source,
          encodeURIComponent(wolfi),
          arch,
          `${pkg.name}-${pkg.version}`,
        )
      : await downloadPackage(url, filename, size, source);
  const apk = join(directory, filename);
  for (const { part, start, end, checksum } of ranges) {
    const algorithm = part === "data" ? "sha256" : "sha1";
    let segment;
    if (typeof input === "string") {
      // apko 1.4.13 keys the signature and control files by the control digest.
      const key = part === "data" ? pkg.data : pkg.control;
      const digest = Buffer.from(
        key.checksum.slice(algorithm.length + 1),
        "base64",
      ).toString("hex");
      const suffix = { signature: "sig", control: "ctl", data: "dat" }[part];
      segment = readFileSync(join(input, `${digest}.${suffix}.tar.gz`));
    } else segment = input.subarray(start, end);
    assert.equal(
      segment.length,
      end - start,
      filename + ": invalid " + part + " length",
    );
    assert.equal(
      algorithm + "-" + hash(algorithm, segment, "base64"),
      checksum,
      `${filename}: ${part} differs from builder lock`,
    );
    writeFileSync(apk, segment, { flag: start === 0 ? "wx" : "a" });
  }
}

export async function snapshot(
  lock: { version: string; contents: { packages: Apk[] } },
  output: string,
  source: string | Download = fetch,
) {
  assert(
    lock.version === "v1" && lock.contents.packages.length,
    "Expected a nonempty apko v1 builder lock",
  );
  mkdirSync(output, { recursive: true });
  assert(
    !lstatSync(output).isSymbolicLink() && !readdirSync(output).length,
    "Builder repository must be a new or empty directory",
  );
  using staging = mkdtempDisposableSync(join(output, ".staging-"));
  for (const pkg of lock.contents.packages)
    await stagePackage(pkg, staging.path, source);
  renameSync(staging.path, join(output, arch)); // Publish only after the entire lock verifies.
}

if (import.meta.main) {
  const [lock, output] = process.argv.slice(2);
  assert(
    lock && output && process.argv.length === 4,
    "Usage: snapshot-builder.mts LOCK REPOSITORY",
  );
  await snapshot(JSON.parse(readFileSync(lock, "utf8")), output);
}
