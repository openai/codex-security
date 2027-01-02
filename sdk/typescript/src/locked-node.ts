import { posix } from "node:path";
import { isMap, isPair, isScalar, parseDocument, visit } from "yaml";
import type { PackagePin } from "./validation/package.js";
import { packageRelease } from "./installed-metadata.js";
import { asRecord, isRecord } from "./record.js";

// Decode unreserved characters and npm's scope marker in one pass.
// Leave separators and percent signs encoded to preserve path boundaries.
function registryPath(path: string) {
  return path.replace(/%[0-9a-f]{2}|%/giu, (escape) => {
    // Keep a stray percent literal so %%32f cannot become a scope separator.
    if (escape === "%") return "%25";
    const char = String.fromCharCode(parseInt(escape.slice(1), 16));
    return /[a-z0-9._~@-]/iu.test(char) ? char : escape;
  });
}

// Private tarball servers can use the same generic packages/ layout.
function matchesNpmmirror(url: string, { name, version }: PackagePin) {
  const cdn = URL.parse(url);
  return (
    cdn?.host === "cdn.npmmirror.com" &&
    registryPath(cdn.pathname) ===
      `/packages/${name}/${version}/${posix.basename(name)}-${version}.tgz`
  );
}

// A mirror's download URL must name this release. An unrelated tarball
// can declare the same package name and version in its manifest.
function registryTarball(url: unknown, pin: PackagePin) {
  if (url === undefined) return true;
  if (typeof url !== "string" || !/^https?:\/\//u.test(url)) return false;
  // URL parsing resolves dot segments (including %2e) before checking the scope.
  const parsed = URL.parse(url);
  if (!parsed) return false;
  const path = registryPath(parsed.pathname);
  if (path.startsWith("/packages/") && matchesNpmmirror(url, pin)) return true;
  const { name, version } = pin;
  const start = path.lastIndexOf(`/${name}/-/`);
  if (start < 0) return matchesCnpmTarball(path.slice(1), pin);
  // Strip mirror prefixes, but never strip a scope from a package name.
  const prefix = posix.basename(path.slice(0, start));
  if (prefix.startsWith("@") && !name.startsWith("@")) return false;
  const tarball = path.slice(start + 1);
  return [version, version.split("+", 1)[0]!].some((release) =>
    matchesNpmTarball(tarball, name, release),
  );
}

export function npmPackages(text: string) {
  const lock = asRecord(JSON.parse(text.replace(/^\uFEFF/u, "")));
  if (!lock) throw new Error("Expected an npm lockfile.");
  const pins: PackagePin[] = [];
  const legacy = !("packages" in lock);
  function read(entries: unknown) {
    if (!isRecord(entries)) throw new Error("Expected an npm package map.");
    for (const [path, pkg] of Object.entries(entries)) {
      if (!isRecord(pkg)) throw new Error("Expected an npm package record.");
      if (pkg["link"]) continue;
      // v2 and later include local workspaces and a second, legacy graph.
      const name = legacy
        ? path
        : /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/u.exec(path)?.[1];
      if (name) {
        const version = pkg["version"];
        const alias =
          typeof version === "string"
            ? /^npm:(.+)@([^@]+)$/u.exec(version)
            : null;
        const [pin] = packageRelease("npm", {
          name: alias?.[1] ?? pkg["name"] ?? name,
          version: alias?.[2] ?? version,
        });
        // npm 6 can write false when there is no tarball URL.
        const url = pkg["resolved"];
        if (pin && (!url || registryTarball(url, pin))) pins.push(pin);
      }
      if (legacy && pkg["dependencies"]) read(pkg["dependencies"]);
    }
  }
  if (!legacy) read(lock["packages"]);
  else if ("dependencies" in lock) read(lock["dependencies"]);
  return distinctReleases(pins);
}

// Parse the bare ID first: in name/1.2.3_peer@4, name isn't a host.
function pnpmRelease(id: string) {
  function release(key: string) {
    const match = /^\/?((?:@[^/]+\/)?[^/@]+)[@/]([^(_]+)/u.exec(key);
    if (match)
      return packageRelease("npm", { name: match[1], version: match[2] })[0];
  }
  const pin = release(id);
  if (pin) return { pin, registry: "" };
  const host = /^[a-zA-Z0-9][\w.-]*(?:\+\d+)?\//u.exec(id)?.[0];
  if (!host) return;
  const hosted = release(id.slice(host.length));
  if (hosted) return { pin: hosted, registry: host.toLowerCase() };
}

// Direct installs use name@URL and put the release version in the package
// record. Importer and snapshot references alone cannot identify the release.
function pnpmCdnPin(id: string, records: unknown[]) {
  const at = id.indexOf("@https://");
  if (at < 1) return;
  const name = id.slice(0, at);
  const url = id.slice(at + 1);
  const version = asRecord(records[0])?.["version"];
  const [pin] = packageRelease("npm", { name, version });
  if (!pin || !matchesNpmmirror(url, pin)) return;
  for (const record of records) {
    if (
      !isRecord(record) ||
      (record["name"] !== undefined && record["name"] !== name) ||
      record["version"] !== pin.version ||
      asRecord(record["resolution"])?.["tarball"] !== url
    )
      return;
  }
  return pin;
}

// A citation can include package keys, importer versions, or just one entry.
export function pnpmVersions(name: string, excerpt: string) {
  const packages = new Map<string, { pin: PackagePin; records: unknown[] }>();
  const direct = new Map<string, unknown[]>();
  visit(parseDocument(excerpt, { schema: "failsafe" }), {
    Pair(_, { key, value }, path) {
      if (!isScalar(key) || typeof key.value !== "string") return;
      const parent = path.at(-2);
      const section = isPair(parent) ? String(parent.key) : undefined;
      const fragment = path.length === 2;
      const source = isMap(value) ? value.get("resolution") : undefined;
      let release;
      if (key.value === name) {
        if (
          !fragment &&
          !["dependencies", "devDependencies", "optionalDependencies"].includes(
            section ?? "",
          )
        )
          return;
        if (!isMap(value) && !isScalar(value)) return;
        const id = isMap(value) ? value.get("version") : value.value;
        if (typeof id !== "string") return;
        release = pnpmRelease(name + "@" + id) ?? pnpmRelease(id);
      } else {
        if (fragment) {
          // Without a section header, a registry ID could be a workspace path.
          if (
            !key.value.startsWith("/") &&
            !key.value.startsWith(name + "@") &&
            !isMap(source)
          )
            return;
        } else if (
          path.length !== 4 ||
          (section !== "packages" && section !== "snapshots")
        )
          return;
        if (
          section !== "snapshots" &&
          key.value.startsWith(name + "@https://")
        ) {
          let records = direct.get(key.value);
          if (!records) direct.set(key.value, (records = []));
          records.push(isMap(value) ? value.toJSON() : null);
          return;
        }
        release = pnpmRelease(key.value);
      }
      if (release?.pin.name !== name) return;
      const { registry, pin } = release;
      // A bare importer version uses the default registry. Peer suffixes
      // vary across snapshots, but do not change the underlying release.
      const id = registry + pin.version;
      let entry = packages.get(id);
      if (!entry) packages.set(id, (entry = { pin, records: [] }));
      if (source !== undefined)
        entry.records.push({
          resolution: isMap(source) ? source.toJSON() : null,
        });
    },
  });
  for (const [id, records] of direct) {
    const pin = pnpmCdnPin(id, records);
    if (pin) packages.set(id, { pin, records });
  }
  // References cannot override a contradictory source for the same ID.
  const versions = new Set<string>();
  for (const { pin, records } of packages.values())
    if (mergedRegistrySource(records, pin)) versions.add(pin.version);
  return [...versions];
}

type Warn = (message: string) => void;

export function yarnPackages(text: string, warn?: Warn) {
  // Yarn 2+ uses the project's configured registry for npm: resolutions.
  if (/^__metadata:/mu.test(text)) {
    warn?.(
      "Skipped unsupported Yarn 2+ lockfile. Versions listed only there were not checked.",
    );
    return [];
  }
  const pins: PackagePin[] = [];
  let skipped = 0;
  for (const entry of text.trimStart().split(/\n(?=\S)/u)) {
    if (entry.startsWith("#")) continue;
    // npm 7 can quote the field names when it updates a Yarn Classic lock.
    const version = /^  (?:"version"|version) "([^"]+)"$/mu.exec(entry)?.[1];
    if (!/^[^\r\n]+:(?:\r?\n|$)/u.test(entry) || !version)
      throw new Error("Expected a Yarn Classic package entry.");
    const url = /^  (?:"resolved"|resolved) "([^"]+)"$/mu.exec(entry)?.[1];
    if (!url) continue; // Local directories have no tarball.
    const pin = yarnRelease(url, version);
    if (pin) pins.push(pin);
    else skipped++;
  }
  if (skipped)
    warn?.(
      `Skipped ${skipped} Yarn resolution${skipped === 1 ? "" : "s"} without a matching public npm tarball.`,
    );
  return distinctReleases(pins);
}

// An alias or resolution can change the package named in the key. Only
// trust the tarball path on Yarn Classic's public registries.
function yarnRelease(url: string, version: string) {
  const tarball = URL.parse(url);
  if (
    !tarball ||
    (tarball.origin !== "https://registry.npmjs.org" &&
      tarball.origin !== "https://registry.yarnpkg.com")
  )
    return;
  // decodeURI leaves %2F escaped. Expand the scope separator first so
  // double-encoded text cannot create a new path boundary.
  const encoded = tarball.pathname
    .replaceAll("%40", "@")
    .replace(/(\/@[^/]+?)%2f/giu, "$1/");
  let path;
  try {
    path = decodeURI(encoded).slice(1);
  } catch {
    return;
  }
  const name = path.split("/-/", 1)[0]!;
  if (matchesNpmTarball(path, name, version))
    return packageRelease("npm", { name, version })[0];
}

export function pnpmPackages(text: string, shard = false, warn?: Warn) {
  // pnpm 11 can prepend an environment lockfile for config dependencies.
  // Both YAML documents have their own packages section.
  const [first, project, extra] =
    !shard && /^\uFEFF?---\r?\n/u.test(text)
      ? text.split(/(?<=\n)---\r?\n/u, 3)
      : [text];
  if (extra !== undefined)
    throw new Error("Unexpected extra pnpm lockfile document.");
  const pins = pnpmDocument(first!, shard, warn);
  return distinctReleases(
    project ? pins.concat(pnpmDocument(project, shard, warn)) : pins,
  );
}

function pnpmDocument(text: string, shard: boolean, warn?: Warn) {
  // Skip large importers and snapshots only for a single plain packages key.
  // Let YAML decode quoted, tagged or otherwise nonstandard top-level keys.
  const header = /(?:^|\n)(packages[ \t]*:|[^\w# \t\r\n-])/gu;
  const section = !shard && header.exec(text);
  if (section && section[1] === "packages:" && !header.test(text)) {
    text = text.slice(section.index).trimStart();
    const end = text.search(/\n[^\s#]/u);
    if (end !== -1) text = text.slice(0, end + 1);
  }
  // YAML's pairwise duplicate-key check is quadratic on large package maps.
  const document = parseDocument(text, {
    schema: "failsafe",
    prettyErrors: false,
    uniqueKeys: false,
  });
  if (document.errors.length) throw document.errors[0];
  let map = document.contents;
  if (!isMap(map)) throw new Error("Expected a pnpm lockfile.");
  const noAliases = { maxAliasCount: 0 };
  const lock: unknown = document.toJS(noAliases);
  if (!shard) {
    const roots = map.items.filter(({ key }) => String(key) === "packages");
    if (roots.length > 1) throw new Error("Found multiple pnpm package maps.");
    if (!roots.length) return [];
    map = roots[0]!.value;
    if (!isMap(map)) throw new Error("Expected a pnpm package map.");
  }

  // YAML conversion keeps the last value. Only inspect pairs when keys collapsed.
  const packages = shard ? lock : asRecord(lock)?.["packages"];
  if (!isRecord(packages)) throw new Error("Expected a pnpm package map.");
  const entries = Object.entries(packages);
  const duplicates = map.items.length !== entries.length;
  if (duplicates && !warn) throw new Error("Found duplicate pnpm package IDs.");
  const groups = duplicates
    ? Map.groupBy(map.items, ({ key }) => String(key))
    : undefined;

  const pins: PackagePin[] = [];
  let repeated = 0;
  let skipped = 0;
  for (const [id, entry] of entries) {
    let source: Record<string, unknown> | undefined;
    const pairs = groups?.get(id);
    const records =
      pairs && pairs.length > 1
        ? pairs.map(({ value }): unknown => value?.toJS(document, noAliases))
        : undefined;
    const pin = pnpmRelease(id)?.pin ?? pnpmCdnPin(id, records ?? [entry]);
    if (records) {
      repeated++;
      source = pin && mergedRegistrySource(records, pin);
      if (!pin || !source) {
        skipped++;
        continue;
      }
    } else {
      if (!isRecord(entry)) throw new Error("Expected a pnpm package record.");
      if (!pin || !registryResolution(entry["resolution"], pin)) continue;
      source = asRecord(entry["resolution"]);
    }
    if (
      registryRelativeTarball(source?.["tarball"], pin) &&
      !identifiesPublicNpm(id, source?.["registry"])
    )
      pin.unverifiedPnpmRegistry = true;
    pins.push(pin);
  }
  if (repeated)
    warn?.(
      `${repeated} duplicate pnpm package ID${repeated === 1 ? "" : "s"}, ${skipped} skipped.`,
    );
  return pins;
}

// A host in the package ID alone cannot establish the tarball's base URL.
function identifiesPublicNpm(id: string, url: unknown) {
  if (
    typeof url !== "string" ||
    URL.parse(url)?.href !== "https://registry.npmjs.org/"
  )
    return false;
  const registry = pnpmRelease(id)?.registry;
  return registry === "" || registry === "registry.npmjs.org/";
}

function registryResolution(source: unknown, pin: PackagePin) {
  if (source === undefined) return true;
  return (
    isRecord(source) &&
    !source["type"] &&
    !source["directory"] &&
    !source["repo"] &&
    (registryTarball(source["tarball"], pin) ||
      registryRelativeTarball(source["tarball"], pin))
  );
}

// Registries may repeat the scope in the tarball filename.
function matchesNpmTarball(path: string, name: string, release: string) {
  return (
    path === `${name}/-/${posix.basename(name)}-${release}.tgz` ||
    path === `${name}/-/${name}-${release}.tgz`
  );
}

// A scoped name occurs twice and either @ can be URL-encoded.
function matchesCnpmTarball(path: string, { name, version }: PackagePin) {
  const published = version.split("+", 1)[0];
  return [published, version].some(
    (release) => path === `${name}/download/${name}-${release}.tgz`,
  );
}

// pnpm resolves a relative tarball against the configured registry. A cnpm
// registry has its own path and can add a query.
function registryRelativeTarball(url: unknown, pin: PackagePin) {
  if (typeof url !== "string") return false;
  const path = registryPath(url.split("?", 1)[0]!);
  const published = pin.version.split("+", 1)[0]!;
  return (
    matchesNpmTarball(path, pin.name, published) ||
    matchesCnpmTarball(path, pin)
  );
}

// Compare URL origins and registry directory spellings. Preserve the exact
// tarball path, including its case and escapes, and compare other values as-is.
function normalizedSourceValue(key: string, value: string) {
  if (key === "integrity") return value;
  const parts = /^(https?:\/\/[^/?#@\\\s]+)(\/[^?#]*)?$/u.exec(value);
  if (!parts) return value;
  const origin = URL.parse(parts[1]!)?.origin;
  if (!origin) return value;
  const path = parts[2] ?? "";
  return origin + path + (key === "registry" && !path.endsWith("/") ? "/" : "");
}

// Peer and development flags do not identify a release. pnpm can omit the
// tarball URL, but two explicit values for the same field must agree.
function mergedRegistrySource(records: unknown[], pin: PackagePin) {
  const known: Record<string, string> = {};
  for (const record of records) {
    if (!isRecord(record)) return;
    const source = record["resolution"];
    if (source === undefined) continue;
    if (!isRecord(source) || !registryResolution(source, pin)) return;
    for (const key of ["integrity", "tarball", "registry"]) {
      const value = source[key];
      if (value === undefined) continue;
      if (typeof value !== "string") return;
      const normalized = normalizedSourceValue(key, value);
      if (key in known && known[key] !== normalized) return;
      known[key] = normalized;
    }
  }
  return known;
}

function distinctReleases(pins: PackagePin[]) {
  const unique = new Map<string, PackagePin>();
  for (const pin of pins) {
    const id = pin.name + "@" + pin.version;
    if (!unique.get(id)?.unverifiedPnpmRegistry) unique.set(id, pin);
  }
  return [...unique.values()];
}
