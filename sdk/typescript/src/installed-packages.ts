import { isUtf8 } from "node:buffer";
import { readdir } from "node:fs/promises";
import { join, posix, sep } from "node:path";
import {
  packageKey,
  releaseKey,
  type InstalledPackage,
} from "./dependency-leads.js";
import { ConfigurationError } from "./errors.js";
import { isMavenPom, mavenPackages } from "./installed-maven.js";
import { cachedGoModule, installedMetadata } from "./installed-metadata.js";
import { isLockfile, lockedPackages } from "./locked-packages.js";
import { withRegularInputFile } from "./prompt-files.js";
import { isWithin } from "./trusted-executable.js";

export const mavenArchive = /\.(?:jar|war|ear)$/iu;

export function isMavenArtifact(path: string) {
  return (
    mavenArchive.test(path) ||
    isMavenPom(path) ||
    /(?:^|\/)META-INF\/maven\/[^/]+\/[^/]+\/pom\.properties$/u.test(path)
  );
}

// Check basenames before running full path patterns on ordinary source files.
const metadataNames = new Set([
  "package.json",
  "METADATA",
  "PKG-INFO",
  "modules.txt",
  "Cargo.toml",
  "pom.xml",
  "pom.properties",
  "go.mod",
  "Cargo.lock",
  "uv.lock",
  "package-lock.json",
  "npm-shrinkwrap.json",
]);

function isMetadataName(name: string) {
  return (
    metadataNames.has(name) ||
    name.endsWith(".yaml") ||
    name.endsWith(".pom") ||
    mavenArchive.test(name)
  );
}

interface MetadataFile {
  path: string;
  parse: ReturnType<typeof installedMetadata>;
  locked: boolean;
  parts: string[];
}

// Keep the original traversal order, independent of when each read finishes.
// Files come first in ascending order, followed by subtrees in descending order.
function inventoryOrder(
  { parts: a }: MetadataFile,
  { parts: b }: MetadataFile,
) {
  for (let i = 0; i < Math.min(a.length, b.length) - 1; i++) {
    if (a[i] !== b[i]) return a[i]! < b[i]! ? 1 : -1;
  }
  if (a.length !== b.length) return a.length - b.length;
  const left = a.at(-1)!;
  const right = b.at(-1)!;
  return left < right ? -1 : left > right ? 1 : 0;
}

// Let every in-flight read close its handles before propagating an error.
async function readBatch<T>(reads: Promise<T>[]) {
  const results = await Promise.allSettled(reads);
  return results.map((result) => {
    if (result.status === "rejected") throw result.reason;
    return result.value;
  });
}

export async function installedPackages({
  repository,
  excludePaths,
  signal,
  warn,
  external = false,
}: {
  repository: string;
  excludePaths: readonly string[];
  signal: AbortSignal;
  warn?: (message: string) => void;
  external?: boolean;
}) {
  function unreadable(error: NodeJS.ErrnoException) {
    signal.throwIfAborted();
    if (error.code === "ENOENT" || error.code === "ENOTDIR") return [];
    if (!warn || (error.code !== "EACCES" && error.code !== "EPERM"))
      throw error;
    warn("Skipped unreadable dependency inventory path: " + error.message);
    return [];
  }

  const excluded = (path: string) =>
    excludePaths.some((root) => isWithin(root, path));
  // Exclusions are normalized relative paths. Once a directory is pruned we
  // never visit its children. Preserve case-insensitive comparisons on Windows.
  const roots = new Set(excludePaths);
  signal.throwIfAborted();
  if (roots.has(".")) return [];
  const pruned =
    process.platform === "win32" ? excluded : (path: string) => roots.has(path);

  const directories = [""];
  const files: MetadataFile[] = [];
  async function visit(directory: string) {
    const entries = await readdir(join(repository, directory), {
      withFileTypes: true,
      // Preserve POSIX filename bytes. Bun drops Dirent metadata in buffer mode.
      encoding: process.platform === "win32" ? "utf8" : "latin1",
    }).catch(unreadable);
    signal.throwIfAborted();
    for (const entry of entries) {
      let name = entry.name;
      if (!entry.isDirectory() && !(entry.isFile() && isMetadataName(name)))
        continue;
      if (process.platform !== "win32" && /[^\x00-\x7f]/u.test(name)) {
        const bytes = Buffer.from(name, "latin1");
        // A replacement character could redirect the next lookup to a symlink.
        if (!isUtf8(bytes)) continue;
        name = bytes.toString();
      }
      if (name === ".git" || name === ".svn") continue;
      const path = directory ? directory + "/" + name : name;
      if (pruned(path)) continue;
      if (entry.isDirectory()) {
        directories.push(path);
        continue;
      }
      const locked =
        !external &&
        isLockfile(path) &&
        !/(?:^|\/)(?:vendor|node_modules|site-packages|registry\/src|pkg\/mod)\//u.test(
          path,
        );
      // The approved directory may itself be node_modules or a cache root.
      const absolute = external
        ? join(repository, path).split(sep).join("/")
        : path;
      const parse =
        external && name === "go.mod"
          ? cachedGoModule(absolute)
          : installedMetadata(name === "modules.txt" ? path : absolute);
      if (!locked && !parse && (external || !isMavenArtifact(path))) continue;
      // A cached POM alone is not an installed artifact.
      if (path.endsWith(".pom")) {
        const jar = name.slice(0, -4) + ".jar";
        if (
          excluded(path.slice(0, -4) + ".jar") ||
          !entries.some((entry) => entry.name === jar && entry.isFile())
        )
          continue;
      }

      // POSIX directory entries were ordered by their original bytes.
      const raw =
        process.platform === "win32"
          ? path
          : Buffer.from(path).toString("latin1");
      files.push({ path, parse, locked, parts: raw.split("/") });
    }
  }

  // Installed copies can live in ignored directories. Bound concurrent reads
  // without limiting how much of the checkout we inspect.
  while (directories.length) {
    signal.throwIfAborted();
    await readBatch(directories.splice(-128).map(visit));
  }
  files.sort(inventoryOrder);

  const malformed: string[] = [];
  async function read({ path, parse, locked }: MetadataFile) {
    const packages = await withRegularInputFile(
      join(repository, path),
      repository,
      async (file): Promise<Omit<InstalledPackage, "locations">[]> => {
        if (mavenArchive.test(path))
          return mavenPackages(path, file.fd, signal);
        const bytes = await file.readFile({ signal });
        if (locked) {
          try {
            return lockedPackages(path, bytes.toString("utf8"));
          } catch {
            malformed.push(path);
            return [];
          }
        }
        if (!parse) return mavenPackages(path, bytes, signal);
        try {
          return parse(bytes.toString("utf8"));
        } catch {
          // Malformed JSON or TOML does not identify an installed release.
          return [];
        }
      },
    ).catch(unreadable);

    return { path, packages, locked };
  }

  const releases = new Map<string, InstalledPackage>();
  const lockedReleases = new Map<string, InstalledPackage>();
  for (let i = 0; i < files.length;) {
    signal.throwIfAborted();
    // Only expand one Maven archive at a time.
    const batch = files.slice(i, i + 8);
    const archive = batch.findIndex(({ path }) => mavenArchive.test(path));
    if (archive !== -1) batch.length = archive + 1;
    i += batch.length;
    for (const { path, packages, locked } of await readBatch(batch.map(read))) {
      for (const pin of packages) {
        const key = releaseKey(pin);
        if (locked) {
          const release = lockedReleases.get(key);
          if (!release)
            lockedReleases.set(key, {
              ...pin,
              locations: [],
              lockfiles: [path],
            });
          else if (release.lockfiles!.at(-1) !== path)
            release.lockfiles!.push(path);
          continue;
        }
        if (pin.roots) {
          pin.roots = pin.roots.filter((root) => !excluded(root));
          if (!pin.roots.length) continue;
        }
        const release = releases.get(key);
        if (!release) releases.set(key, { ...pin, locations: [path] });
        else {
          if (release.locations.at(-1) !== path) release.locations.push(path);
          if (pin.roots)
            for (const root of pin.roots) (release.roots ??= []).push(root);
        }
      }
    }
  }
  if (malformed.length) {
    const message = `Could not parse ${malformed.length} dependency lockfile${malformed.length === 1 ? "" : "s"}: ${malformed.sort().slice(0, 3).join(", ")}.`;
    if (!warn) throw new ConfigurationError(message);
    warn(message);
  }
  const packages = [...releases.values()];
  // Stale Python metadata can name two releases for the same installed
  // module. Keep both matches but only accept source from unambiguous sites.
  const python = packages.filter((pkg) => pkg.ecosystem === "PyPI");
  for (const versions of Map.groupBy(python, packageKey).values()) {
    if (versions.length === 1) continue;
    const owners = new Map<string, InstalledPackage | null>();
    for (const pin of versions) {
      pin.roots = [];
      for (const path of pin.locations) {
        const site = posix.dirname(posix.dirname(path));
        const prior = owners.get(site);
        owners.set(site, prior === undefined || prior === pin ? pin : null);
      }
    }
    for (const [site, owner] of owners) owner?.roots!.push(site);
  }
  // A lockfile identifies a candidate, never an installation.
  for (const [key, pin] of lockedReleases) {
    const installed = releases.get(key);
    if (installed) installed.lockfiles = pin.lockfiles;
    else packages.push(pin);
  }
  return packages;
}
