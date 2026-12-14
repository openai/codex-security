import { isUtf8 } from "node:buffer";
import { readdir } from "node:fs/promises";
import { join, posix } from "node:path";
import { packageKey, type InstalledPackage } from "./dependency-leads.js";
import { isMavenPom, mavenPackages } from "./installed-maven.js";
import { installedMetadata } from "./installed-metadata.js";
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

// Installed copies commonly live in hidden, Git-ignored directories. Walk the
// checkout itself, skipping directory links and pruning exclusions before reads.
export async function installedPackages({
  repository,
  excludePaths,
  signal,
  warn,
}: {
  repository: string;
  excludePaths: readonly string[];
  signal: AbortSignal;
  warn?: (message: string) => void;
}) {
  function unreadable(error: NodeJS.ErrnoException) {
    signal.throwIfAborted();
    if (error.code === "ENOENT" || error.code === "ENOTDIR") return [];
    if (!warn || (error.code !== "EACCES" && error.code !== "EPERM"))
      throw error;
    warn("Skipped unreadable dependency inventory path: " + error.message);
    return [];
  }

  const releases = new Map<string, InstalledPackage>();
  const excluded = (path: string) =>
    excludePaths.some((root) => isWithin(root, path));
  const directories = [""];
  while (directories.length) {
    signal.throwIfAborted();
    const directory = directories.pop()!;
    const entries = await readdir(join(repository, directory), {
      withFileTypes: true,
      // Preserve POSIX filename bytes. Bun drops Dirent metadata in buffer mode.
      encoding: process.platform === "win32" ? "utf8" : "latin1",
    }).catch(unreadable);
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      let name = entry.name;
      if (process.platform !== "win32" && /[^\x00-\x7f]/u.test(name)) {
        const bytes = Buffer.from(name, "latin1");
        // A replacement character could redirect the next lookup to a symlink.
        if (!isUtf8(bytes)) continue;
        name = bytes.toString();
      }
      if (name === ".git" || name === ".svn") continue;
      const path = directory ? directory + "/" + name : name;
      if (excluded(path)) continue;
      if (entry.isDirectory()) {
        directories.push(path);
        continue;
      }
      if (!entry.isFile()) continue;
      const parse = installedMetadata(path);
      if (!parse && !isMavenArtifact(path)) continue;
      // A cached POM alone is not an installed artifact.
      if (path.endsWith(".pom")) {
        const jar = name.slice(0, -4) + ".jar";
        if (
          excluded(path.slice(0, -4) + ".jar") ||
          !entries.some((entry) => entry.name === jar && entry.isFile())
        )
          continue;
      }
      signal.throwIfAborted();
      const packages = await withRegularInputFile(
        join(repository, path),
        repository,
        async (file): Promise<Omit<InstalledPackage, "locations">[]> => {
          if (mavenArchive.test(path))
            return mavenPackages(path, file.fd, signal);
          const bytes = await file.readFile({ signal });
          if (!parse) return mavenPackages(path, bytes, signal);
          try {
            return parse(bytes.toString("utf8"));
          } catch {
            // Malformed JSON or TOML does not identify an installed release.
            return [];
          }
        },
      ).catch(unreadable);
      for (const pin of packages) {
        if (pin.roots) {
          pin.roots = pin.roots.filter((root) => !excluded(root));
          if (!pin.roots.length) continue;
        }
        const key = JSON.stringify([packageKey(pin), pin.version]);
        const release = releases.get(key);
        if (!release) releases.set(key, { ...pin, locations: [path] });
        else {
          if (release.locations.at(-1) !== path) release.locations.push(path);
          if (pin.roots)
            for (const root of pin.roots) release.roots!.push(root);
        }
      }
    }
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
  return packages;
}
