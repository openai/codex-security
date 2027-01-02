import { isUtf8 } from "node:buffer";
import { readdir } from "node:fs/promises";
import { basename, join, posix } from "node:path";
import {
  packageKey,
  releaseKey,
  type InstalledPackage,
  type PackagePin,
} from "./validation/package.js";
import { ConfigurationError } from "./errors.js";
import { isMavenPom, mavenPackages } from "./installed-maven.js";
import { directUrlOrigin, installedMetadata } from "./installed-metadata.js";
import {
  lockfileNames,
  lockfileParser,
  uvPackages,
} from "./locked-packages.js";
import { parseProject, projectDependencies } from "./maven-project.js";
import { withRegularInputFile } from "./prompt-files.js";
import { isWithin } from "./trusted-executable.js";
import { pythonVersionKey } from "./validation/python-version.js";

export const mavenArchive = /\.(?:jar|war|ear|hpi|jpi)$/iu;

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
  ...lockfileNames,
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
  project: boolean;
  // A null path means the sidecar exists but cannot be read in this scope.
  directUrl?: string | null;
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
  onArchiveLimit = warn,
  external = false,
}: {
  repository: string;
  excludePaths: readonly string[];
  signal: AbortSignal;
  warn?: (message: string) => void;
  onArchiveLimit?: (message: string) => void;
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
  const unsupported: string[] = [];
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
      const lock = external
        ? undefined
        : lockfileParser(path, name === "go.mod" ? incomplete : warn);
      const skip = !external && !lock && lockfileNames.has(name);
      const project = !external && name === "pom.xml" && !isMavenPom(path);
      if (
        (lock || skip || project) &&
        /(?:^|\/)(?:vendor|node_modules|site-packages|registry\/src|pkg\/mod)\//u.test(
          path,
        )
      )
        continue;
      if (skip) {
        unsupported.push(path);
        continue;
      }
      const parse =
        lock ?? installedMetadata(path, external ? repository : undefined);
      if (!parse && !project && (external || !isMavenArtifact(path))) continue;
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
      // An external source can itself be the dist-info directory.
      let directUrl: string | null | undefined;
      if (
        name === "METADATA" &&
        (directory || basename(repository)).endsWith(".dist-info")
      ) {
        const sidecar = entries.find(
          (entry) => entry.name === "direct_url.json",
        );
        if (sidecar) {
          const relative = posix.join(directory, sidecar.name);
          directUrl = sidecar.isFile() && !pruned(relative) ? relative : null;
        }
      }
      files.push({
        directUrl,
        path,
        parse,
        locked: Boolean(lock) || project,
        project,
        parts: raw.split("/"),
      });
    }
  }

  // Installed copies can live in ignored directories. Bound concurrent reads
  // without limiting how much of the checkout we inspect.
  while (directories.length) {
    signal.throwIfAborted();
    await readBatch(directories.splice(-128).map(visit));
  }
  // Installed metadata wins over a lockfile for the same release. Process it
  // first so adding a lockfile never changes the order of installed packages.
  files.sort(
    (a, b) => Number(a.locked) - Number(b.locked) || inventoryOrder(a, b),
  );

  function incomplete(message: string) {
    if (!warn) throw new ConfigurationError(message);
    warn(message);
  }
  const skipped: SkippedUvRelease[] = [];
  const malformed = new Set<string>();
  const projects = new Map<string, ReturnType<typeof parseProject>>();
  async function read(file: MetadataFile) {
    const { path, parse, locked, project, directUrl } = file;
    const packages = await withRegularInputFile(
      join(repository, path),
      repository,
      async (file): Promise<Omit<InstalledPackage, "locations">[]> => {
        if (mavenArchive.test(path))
          return mavenPackages(path, file.fd, signal, onArchiveLimit);
        const bytes = await file.readFile({ signal });
        if (!parse && !project) return mavenPackages(path, bytes, signal);
        try {
          const text = bytes.toString("utf8");
          if (!parse) {
            projects.set(path, parseProject(path, text));
            return [];
          }
          if (parse !== uvPackages) return parse(text);
          return uvPackages(text, (pin, host) =>
            skipped.push({ key: uvKey(pin), path, host }),
          );
        } catch (error) {
          // Strict inventory can reject a valid file with unresolved releases.
          if (error instanceof ConfigurationError) throw error;
          if (locked) malformed.add(path);
          return [];
        }
      },
    ).catch(unreadable);

    if (directUrl === undefined || !packages.length)
      return { path, packages, locked };
    const direct =
      directUrl === null
        ? "unknown"
        : await withRegularInputFile(
            join(repository, directUrl),
            repository,
            async (file) =>
              directUrlOrigin(
                await file.readFile({ encoding: "utf8", signal }),
              ),
          ).catch((error: NodeJS.ErrnoException) => {
            unreadable(error);
            return "unknown" as const;
          });
    return { path, packages, locked, direct };
  }

  const releases = new Map<string, InstalledPackage>();
  const skippedCopies: InstalledPackage[] = [];
  function record({
    direct,
    path,
    packages,
    locked,
  }: Awaited<ReturnType<typeof read>>) {
    for (const pin of packages) {
      if (direct) {
        const copy = `Skipped installed Python package ${pin.name}@${pin.version} at ${path}`;
        if (direct === "unknown")
          incomplete(
            `${copy} because direct_url.json could not identify its origin.`,
          );
        else warn?.(`${copy} (${direct} in direct_url.json).`);
        skippedCopies.push({ ...pin, locations: [path] });
        continue;
      }
      if (pin.roots) {
        pin.roots = pin.roots.filter((root) => !excluded(root));
        if (!pin.roots.length) continue;
      }
      const key = releaseKey(pin);
      let release = releases.get(key);
      if (!release) {
        release = { ...pin, locations: [] };
        releases.set(key, release);
      } else if (pin.roots) {
        for (const root of pin.roots) (release.roots ??= []).push(root);
      }
      // Another copy with the same version cannot identify this one's registry.
      if (pin.unverifiedPnpmRegistry) release.unverifiedPnpmRegistry = true;
      // Lockfiles can identify affected releases but cannot supply source.
      const paths = locked ? (release.lockfiles ??= []) : release.locations;
      if (paths.at(-1) !== path) paths.push(path);
    }
  }

  for (let i = 0; i < files.length;) {
    signal.throwIfAborted();
    // Only expand one Maven archive at a time.
    const batch = files.slice(i, i + 8);
    const archive = batch.findIndex(({ path }) => mavenArchive.test(path));
    if (archive !== -1) batch.length = archive + 1;
    i += batch.length;
    for (const result of await readBatch(batch.map(read))) record(result);
  }
  // A module can take versions from a parent that is read after it.
  const {
    packages: declared,
    unresolved,
    unresolvedModules,
    unresolvedParents,
  } = projectDependencies(projects);
  for (const { path } of files) {
    const packages = declared.get(path);
    if (packages) record({ path, packages, locked: true });
  }
  if (unresolved.length)
    warn?.(
      `Could not determine the version of ${unresolved.length} Maven dependenc${unresolved.length === 1 ? "y" : "ies"} from pom.xml files in the checkout: ${unresolved.slice(0, 3).join(", ")}. Known advisories for ${unresolved.length === 1 ? "it" : "them"} were not checked.`,
    );
  if (unresolvedParents.length)
    warn?.(
      `Could not resolve ${unresolvedParents.length} Maven parent POM${unresolvedParents.length === 1 ? "" : "s"} with version ranges in the checkout: ${unresolvedParents.slice(0, 3).join(", ")}. Inherited dependencies may be missing.`,
    );
  if (unresolvedModules.length)
    warn?.(
      `Could not resolve ${unresolvedModules.length} Maven module path${unresolvedModules.length === 1 ? "" : "s"} in the checkout: ${unresolvedModules.slice(0, 3).join(", ")}. Local dependencies may be reported as external.`,
    );
  if (malformed.size) {
    incomplete(
      `Could not parse ${malformed.size} dependency lockfile${malformed.size === 1 ? "" : "s"}: ${examples(malformed)}.`,
    );
  }
  // Strict mode allows these, as it does a checkout with no known versions.
  if (unsupported.length)
    warn?.(
      `Skipped ${unsupported.length} unsupported dependency lockfile${unsupported.length === 1 ? "" : "s"}: ${unsupported.sort().slice(0, 3).join(", ")}. Versions listed only there were not checked.`,
    );
  const packages = [...releases.values()];
  if (skipped.length) {
    const message = uvCoverageWarning(
      files,
      packages,
      skipped.filter(({ path }) => !malformed.has(path)),
    );
    if (message) incomplete(message);
  }
  // A skipped copy can still own the code in a site with stale metadata.
  assignPythonSites(packages.concat(skippedCopies));
  return packages;
}

type SkippedUvRelease = { key: string; path: string; host: string };

function uvKey(pin: PackagePin) {
  return packageKey(pin) + "@" + pythonVersionKey(pin.version);
}

function uvCoverageWarning(
  files: MetadataFile[],
  packages: InstalledPackage[],
  skipped: SkippedUvRelease[],
) {
  // Every uv.lock bounds its own project, even if it lists no private releases.
  const projects = new Map<string, Set<string>>();
  for (const file of files)
    if (file.parse === uvPackages)
      projects.set(posix.dirname(file.path), new Set());
  for (const pin of packages) {
    if (pin.ecosystem !== "PyPI" || !pin.locations.length) continue;
    const key = uvKey(pin);
    for (const location of pin.locations) {
      let dir = posix.dirname(location);
      while (dir !== "." && !projects.has(dir)) dir = posix.dirname(dir);
      projects.get(dir)?.add(key);
    }
  }
  const keys = new Set<string>();
  const paths = new Set<string>();
  const hosts = new Set<string>();
  for (const { key, path, host } of skipped) {
    if (projects.get(posix.dirname(path))?.has(key)) continue;
    keys.add(key);
    paths.add(path);
    hosts.add(host);
  }
  const count = keys.size;
  if (count)
    return `Skipped ${count} Python release${count === 1 ? "" : "s"} in ${examples(paths)} because the index (${examples(hosts)}) is not PyPI. If you trust the project, run uv sync in its directory and scan again.`;
}

function examples(values: Set<string>) {
  return (
    [...values].sort().slice(0, 3).join(", ") + (values.size > 3 ? ", …" : "")
  );
}

function assignPythonSites(packages: InstalledPackage[]) {
  // Stale Python metadata can name two releases for the same installed
  // module. Keep both matches but only accept source from unambiguous sites.
  const python = packages.filter(
    (pkg) => pkg.ecosystem === "PyPI" && pkg.locations.length,
  );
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
}
