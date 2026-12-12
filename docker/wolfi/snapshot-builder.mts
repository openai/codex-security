import { hash } from "node:crypto";
import fs from "node:fs";
import { dirname, join } from "node:path";

type Part = { checksum: string; range: string };
type LockedPackage = {
  name: string;
  version: string;
  architecture: string;
  url: string;
  signature: Part;
  control: Part;
  data: Part;
};

const repository = "https://packages.wolfi.dev/os";
const arch = "x86_64";
const validName = (s: string) =>
  typeof s === "string" && /^[a-zA-Z0-9][a-zA-Z0-9.+_~-]*$/.test(s);

function stagePackage(pkg: LockedPackage, cache: string, output: string) {
  const stem = `${pkg.name}-${pkg.version}`;
  if (
    !validName(pkg.name) ||
    !validName(pkg.version) ||
    pkg.architecture !== arch ||
    pkg.url !== `${repository}/${arch}/${stem}.apk`
  ) {
    throw new Error(`Unexpected package source or architecture: ${stem}`);
  }

  const directory = join(cache, encodeURIComponent(repository), arch, stem);
  const apk = join(output, `${stem}.apk`);
  let offset = 0;
  // apko 1.4.13 names both the signature and control by the control hash.
  for (const [name, suffix, algorithm, key] of [
    ["signature", "sig", "sha1", pkg.control.checksum],
    ["control", "ctl", "sha1", pkg.control.checksum],
    ["data", "dat", "sha256", pkg.data.checksum],
  ] as const) {
    const part = pkg[name];
    if (name === "signature" && part.range === "" && part.checksum === "")
      continue;
    const digest = Buffer.from(key.slice(algorithm.length + 1), "base64");
    const file = `${digest.toString("hex")}.${suffix}.tar.gz`;
    const bytes = fs.readFileSync(join(directory, file));
    const range = `bytes=${offset}-${offset + bytes.length - 1}`;
    const checksum = `${algorithm}-${hash(algorithm, bytes, "base64")}`;
    if (!bytes.length || part.range !== range || part.checksum !== checksum)
      throw new Error(`${stem}: ${name} differs from builder lock`);
    fs.writeFileSync(apk, bytes, { flag: offset === 0 ? "wx" : "a" });
    offset += bytes.length;
  }
}

const [lockFile, cache, destination] = process.argv.slice(2);
if (!lockFile || !cache || !destination || process.argv.length !== 5) {
  throw new Error("Usage: snapshot-builder.mts LOCK APKO_CACHE DESTINATION");
}
const lock = JSON.parse(fs.readFileSync(lockFile, "utf8"));
const packages: LockedPackage[] = lock.contents.packages;
if (lock.version !== "v1" || !Array.isArray(packages) || !packages.length) {
  throw new Error("Expected a nonempty apko v1 builder lock");
}

fs.mkdirSync(dirname(destination), { recursive: true });
const staging = fs.mkdtempSync(join(dirname(destination), ".snapshot-"));
try {
  const directory = join(staging, arch);
  fs.mkdirSync(directory);
  for (const pkg of packages) stagePackage(pkg, cache, directory);
  fs.renameSync(staging, destination);
} finally {
  fs.rmSync(staging, { recursive: true, force: true });
}
