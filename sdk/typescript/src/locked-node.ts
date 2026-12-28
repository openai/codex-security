import { posix } from "node:path";
import { isMap, isPair, isScalar, parse, parseDocument, visit } from "yaml";
import type { PackagePin } from "./dependency-leads.js";
import { packageRelease } from "./installed-metadata.js";
import { asRecord, isRecord } from "./record.js";

// Private tarball servers can use the same generic packages/ layout.
function matchesNpmmirror(url: string, { name, version }: PackagePin) {
  const cdn = URL.parse(url);
  return (
    cdn?.host === "cdn.npmmirror.com" &&
    cdn.pathname.replace("%40", "@") ===
      `/packages/${name}/${version}/${posix.basename(name)}-${version}.tgz`
  );
}

// A mirror's download URL must name this release. An unrelated tarball
// can declare the same package name and version in its manifest.
function registryTarball(url: unknown, pin: PackagePin) {
  if (url === undefined) return true;
  if (typeof url !== "string") return false;
  const path = /^https?:\/\/[^/?#]+\/([^?#]+)/u.exec(url)?.[1];
  if (path?.startsWith("packages/") && matchesNpmmirror(url, pin)) return true;
  return (
    path?.includes("/-/", 1) ||
    (path !== undefined && matchesCnpmTarball(path, pin))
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
        if (pin && registryTarball(pkg["resolved"], pin)) pins.push(pin);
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

export function yarnPackages(text: string) {
  // Yarn 2 and later write YAML. As for pnpm, skip its quadratic key check.
  if (/^__metadata:/mu.test(text)) {
    const { __metadata: _, ...entries } = parse(text, { uniqueKeys: false });
    return resolvedReleases(
      Object.values<{ resolution: string }>(entries).map(
        (entry) => entry.resolution,
      ),
    );
  }
  const pins: PackagePin[] = [];
  for (const entry of text.split(/\n(?=\S)/u)) {
    if (entry.startsWith("#")) continue;
    // An alias is written as alias@npm:name@range.
    const key = /^"?(?:.+@npm:)?(@?[^@"\n]+)(?:@.*)?:$/mu.exec(entry)?.[1];
    // Early npm 7 releases quote the field names when they update this file.
    const version = /^ {2}"?version"? "(.+)"$/mu.exec(entry)?.[1];
    if (!key || !version) throw new Error("Expected a Yarn package entry.");
    // Unlike npm, Yarn records a local directory by leaving out its URL.
    const url = /^ {2}"?resolved"? "(.+)"$/mu.exec(entry)?.[1];
    // An alias without a range or a resolution leaves the package's real name
    // out of the key. A registry URL has it: name/-/name-version.tgz.
    const name =
      url && /\/((?:@[^/]+\/)?[^/]+)\/-\//u.exec(decodeURIComponent(url))?.[1];
    const [pin] = packageRelease("npm", { name: name ?? key, version });
    if (pin && url && registryTarball(url, pin)) pins.push(pin);
  }
  return pins;
}

export function bunPackages(text: string) {
  // Bun writes JSON with trailing commas, which YAML accepts.
  const { packages } = parse(text, { uniqueKeys: false });
  return resolvedReleases(Object.values<[string]>(packages).map(([id]) => id));
}

// Yarn writes name@npm:version and Bun writes name@version. Local, Git and
// tarball packages have a path or URL there, which isn't a valid version.
function resolvedReleases(ids: string[]) {
  return distinctReleases(
    ids.flatMap((id) => {
      const [, name, version] = id.match(/^(.+)@(?:npm:)?([^:]+)/u) ?? [];
      return packageRelease("npm", { name, version });
    }),
  );
}

type Warn = (message: string) => void;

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
  const lock = document.toJS(noAliases);
  if (!shard) {
    const roots = map.items.filter(({ key }) => String(key) === "packages");
    if (roots.length > 1) throw new Error("Found multiple pnpm package maps.");
    if (!roots.length) return [];
    map = roots[0]!.value;
    if (!isMap(map)) throw new Error("Expected a pnpm package map.");
  }

  // YAML conversion keeps the last value. Only inspect pairs when keys collapsed.
  const entries = Object.entries(shard ? lock : lock.packages);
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
    const pin =
      pnpmRelease(id)?.pin ??
      pnpmCdnPin(
        id,
        pairs?.map((p) => p.value?.toJS(document, noAliases)) ?? [entry],
      );
    if (pairs && pairs.length > 1) {
      repeated++;
      const records = pairs.map((p) => p.value?.toJS(document, noAliases));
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

// A scoped name occurs twice and either @ can be URL-encoded.
function matchesCnpmTarball(path: string, { name, version }: PackagePin) {
  return (
    path.replaceAll("%40", "@") === `${name}/download/${name}-${version}.tgz`
  );
}

// pnpm resolves a relative tarball against the configured registry. A cnpm
// registry has its own path and can add a query.
function registryRelativeTarball(url: unknown, pin: PackagePin) {
  if (typeof url !== "string") return false;
  const path = url.split("?", 1)[0]!;
  const { name, version } = pin;
  const basename = posix.basename(name);
  // pnpm can omit build metadata and can repeat the scope in the filename.
  const published = version.split("+", 1)[0];
  return (
    path === `${name}/-/${basename}-${published}.tgz` ||
    path === `${name}/-/${name}-${published}.tgz` ||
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
