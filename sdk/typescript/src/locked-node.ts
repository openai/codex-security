import { getLocation } from "jsonc-parser";
import { posix } from "node:path";
import {
  isMap,
  isPair,
  isScalar,
  parseDocument,
  visit,
  type YAMLMap,
} from "yaml";
import type { PackagePin } from "./validation/package.js";
import { packageRelease } from "./installed-metadata.js";
import { parseUniqueJson } from "./json-keys.js";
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

export function npmPackages(text: string, file?: Buffer, startLine = 1) {
  const pinned = file?.toString("utf8");
  const fragment = pinned !== undefined && pinned.trim() !== text.trim();
  const column = fragment ? text.search(/\S/u) : 0;
  const member = text[column] === '"';
  if (fragment) {
    text = text.trim().replace(/,$/u, "");
    if (member) text = `{${text}}`;
  }
  let lock = asRecord(parseUniqueJson(text.replace(/^\uFEFF/u, "")));
  if (!lock) throw new Error("Expected an npm lockfile.");
  if (fragment) {
    // A row outside the installed package map can look like a valid release.
    const document = asRecord(parseUniqueJson(pinned.trim()));
    if (!document) return [];
    const section = "packages" in document ? "packages" : "dependencies";
    let offset = 0;
    for (let line = 1; line < startLine; line++)
      offset = pinned.indexOf("\n", offset) + 1;
    const path = getLocation(pinned, offset + column).path;
    if (member) path.pop();
    // npm v1 can nest dependency maps under other installed packages.
    if (
      (section === "packages" && path.length > 1) ||
      path.some((key, i) =>
        i % 2 === 0 ? key !== section : typeof key !== "string",
      )
    )
      return [];
    lock = { [section]: path.length % 2 ? lock : lock[section] };
  }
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

// Direct installs use name@URL. Only a package row with the exact version
// and tarball proves the release. Inspect YAML fields before they collapse.
function pnpmCdnPin(id: string, rows: unknown[]) {
  const at = id.indexOf("@https://");
  if (at < 1) return;
  const name = id.slice(0, at);
  const url = id.slice(at + 1);
  if (URL.parse(url)?.host !== "cdn.npmmirror.com") return;
  for (const row of rows) {
    if (!isMap(row)) return;
    const source = row.get("resolution");
    if (
      repeatedField(row, "name") ||
      repeatedField(row, "version") ||
      repeatedField(row, "resolution") ||
      (isMap(source) && repeatedField(source, "tarball"))
    )
      return null;
  }
  const version = isMap(rows[0]) ? rows[0].get("version") : undefined;
  const [pin] = packageRelease("npm", { name, version });
  if (!pin || !matchesNpmmirror(url, pin)) return;
  for (const row of rows) {
    if (
      !isMap(row) ||
      (row.has("name") && row.get("name") !== name) ||
      row.get("version") !== pin.version ||
      row.getIn(["resolution", "tarball"]) !== url
    )
      return;
  }
  return pin;
}

type PnpmGroup = { pin: PackagePin; sources: unknown[]; repeated: number };

// Inspect pairs before get() or toJSON() can discard conflicting fields.
function repeatedField(map: YAMLMap, name: string) {
  let found = false;
  for (const { key } of map.items) {
    if (String(key) !== name) continue;
    if (found) return true;
    found = true;
  }
  return false;
}

function pnpmGroup(
  groups: Map<string, PnpmGroup>,
  id: string,
  pin: PackagePin,
) {
  let group = groups.get(id);
  if (!group) groups.set(id, (group = { pin, sources: [], repeated: 0 }));
  return group;
}

// Peer variants share a release. Distinct registry hosts can supply independent copies.
function releaseId({
  registry,
  pin,
}: NonNullable<ReturnType<typeof pnpmRelease>>) {
  return registry + pin.name + "@" + pin.version;
}

function resolution(value: unknown) {
  if (isMap(value) && value.has("resolution")) {
    const source = value.get("resolution");
    const unique =
      isMap(source) &&
      !repeatedField(value, "resolution") &&
      new Set(source.items.map(({ key }) => String(key))).size ===
        source.items.length;
    return unique ? source.toJSON() : null;
  }
}

function pnpmDocuments(text: string, shard: boolean) {
  // pnpm 11 can prepend a separate environment lockfile for config dependencies.
  const docs =
    !shard && /^\uFEFF?---\r?\n/u.test(text)
      ? text.split(/(?<=\n)---\r?\n/u, 3)
      : [text];
  if (docs.length > 2)
    throw new Error("Unexpected extra pnpm lockfile document.");
  if (docs[1] === "") docs.pop();
  return docs;
}

function parsePnpm(text: string) {
  // Pairwise YAML duplicate-key checking is quadratic on large package maps.
  const doc = parseDocument(text, {
    schema: "failsafe",
    prettyErrors: false,
    uniqueKeys: false,
  });
  if (doc.errors.length) throw doc.errors[0];
  if (text.includes("*"))
    visit(doc, {
      Alias() {
        throw new Error("Unexpected pnpm lockfile alias.");
      },
    });
  if (!isMap(doc.contents)) throw new Error("Expected a pnpm lockfile.");
  if (repeatedField(doc.contents, "packages"))
    throw new Error("Found multiple pnpm package maps.");
  return doc.contents;
}

// A citation can include package keys, importer versions, or just one entry.
export function pnpmVersions(
  name: string,
  excerpt: string,
  shard?: string,
  file?: Buffer,
  startLine = 1,
  packageShard?: Buffer,
) {
  function releases(text: string, complete: boolean) {
    const packages = new Map<string, PnpmGroup>();
    const direct = new Map<string, unknown[]>();
    const snapshots = new Set<string>();
    const confirmed = new Set<string>();
    visit(parsePnpm(text), {
      Pair(_, { key, value }, path) {
        if (!isScalar(key) || typeof key.value !== "string") return;
        const parent = path.at(-2);
        const fragment = path.length === 1;
        if (shard && !fragment) return;
        const section = isPair(parent) ? String(parent.key) : shard;
        const specifier =
          fragment && isMap(value) ? value.get("specifier") : undefined;
        let release;
        const dependency =
          !shard &&
          (fragment
            ? key.value === name ||
              specifier === "npm:" + name ||
              (typeof specifier === "string" &&
                specifier.startsWith("npm:" + name + "@"))
            : [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
              ].includes(section ?? ""));
        if (dependency) {
          if (!isMap(value) && !isScalar(value)) return;
          const id = isMap(value) ? value.get("version") : value.value;
          if (typeof id !== "string") return;
          if (key.value !== name && !id.includes(name)) return;
          release =
            key.value === name
              ? (pnpmRelease(name + "@" + id) ?? pnpmRelease(id))
              : pnpmRelease(id);
          if (release?.pin.name !== name) return;
          const importer = path.at(-1);
          if (isMap(importer) && repeatedField(importer, key.value)) return;
          if (
            isMap(value) &&
            (repeatedField(value, "version") ||
              repeatedField(value, "specifier"))
          )
            return;
        } else {
          if (fragment) {
            // Without a section header, a registry ID could be a workspace path.
            if (
              !shard &&
              !key.value.startsWith("/") &&
              !key.value.startsWith(name + "@") &&
              !(isMap(value) && isMap(value.get("resolution")))
            )
              return;
          } else if (
            path.length !== 3 ||
            (section !== "packages" && section !== "snapshots")
          )
            return;
          if (
            section !== "snapshots" &&
            key.value.startsWith(name + "@https://")
          ) {
            let rows = direct.get(key.value);
            if (!rows) direct.set(key.value, (rows = []));
            rows.push(value);
            return;
          }
          release = pnpmRelease(key.value);
        }
        if (release?.pin.name !== name) return;
        const id = releaseId(release);
        const top = path[1];
        if (
          complete &&
          (shard === "snapshots" ||
            (isPair(top) && String(top.key) === "snapshots"))
        )
          snapshots.add(id);
        if (section === "packages" && isMap(value)) confirmed.add(id);
        const group = pnpmGroup(packages, id, release.pin);
        if (isMap(value)) group.sources.push(resolution(value));
        // An excerpt can end with a bare ID, but a scalar is not a package row.
        if (
          !dependency &&
          !isMap(value) &&
          !(isScalar(value) && value.value === "")
        )
          group.sources.push(null);
      },
    });
    // Merge the sibling's resolutions into the cited snapshot groups only.
    // Keep all peer variants until their sources have been checked together.
    if (shard === "snapshots" && snapshots.size && packageShard) {
      const rows = parsePnpm(packageShard.toString("utf8"));
      for (const { key, value } of rows.items) {
        if (!isScalar(key) || typeof key.value !== "string") continue;
        const release = pnpmRelease(key.value);
        if (release?.pin.name !== name) continue;
        const id = releaseId(release);
        if (!snapshots.has(id)) continue;
        if (isMap(value)) confirmed.add(id);
        packages.get(id)!.sources.push(isMap(value) ? resolution(value) : null);
      }
    }
    for (const [id, rows] of direct) {
      const pin = pnpmCdnPin(id, rows);
      if (pin)
        packages.set(id, { pin, sources: rows.map(resolution), repeated: 0 });
    }
    const valid = new Map<string, string>();
    for (const [id, { pin, sources }] of packages) {
      // Each snapshot must refer to an eligible package in this lock.
      if (snapshots.has(id) && !confirmed.has(id)) continue;
      if (mergedRegistrySource(sources, pin)) valid.set(id, pin.version);
    }
    return valid;
  }

  const versions = new Set<string>();
  const documents = pnpmDocuments(file?.toString("utf8") ?? excerpt, !!shard);
  // The environment and project can lock different copies of the same release.
  let index =
    documents.length === 2 && startLine >= documents[0]!.split("\n").length
      ? 1
      : 0;
  for (const text of pnpmDocuments(excerpt, !!shard)) {
    const document = documents[index++];
    const cited = releases(text, text === document);
    if (!cited.size || document === undefined) continue;
    // Check uncited resolutions before discarding registry and peer identity.
    // A different registry's copy of the same version cannot prove this pin.
    const locked = text === document ? cited : releases(document, true);
    for (const [id, version] of cited)
      if (locked.get(id) === version) versions.add(version);
  }
  return [...versions];
}

type Warn = (message: string) => void;

export function pnpmPackages(text: string, shard = false, warn?: Warn) {
  return distinctReleases(
    pnpmDocuments(text, shard).flatMap((doc) => pnpmDocument(doc, shard, warn)),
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
  const root = parsePnpm(text);
  if (!shard && !root.has("packages")) return [];
  const map = shard ? root : root.get("packages", true);
  if (!isMap(map)) throw new Error("Expected a pnpm package map.");

  const groups = new Map<string, PnpmGroup>();
  let repeated = 0;
  let skipped = 0;
  let conflicts = 0;
  for (const [id, entries] of Map.groupBy(map.items, ({ key }) =>
    String(key),
  )) {
    const duplicate = entries.length > 1;
    if (duplicate) {
      if (!warn) throw new Error("Found duplicate pnpm package IDs.");
      repeated++;
    } else if (!isMap(entries[0]!.value)) {
      throw new Error("Expected a pnpm package record.");
    }
    const release = pnpmRelease(id);
    const pin =
      release?.pin ??
      pnpmCdnPin(
        id,
        entries.map((p) => p.value),
      );
    if (!pin) {
      if (duplicate) skipped++;
      else if (pin === null) conflicts++;
      continue;
    }
    const group = pnpmGroup(groups, release ? releaseId(release) : id, pin);
    if (duplicate) group.repeated++;
    const sources = entries.map(({ value }) =>
      isMap(value) ? resolution(value) : null,
    );
    // Only the same package ID can supply a missing registry for its tarball.
    const source = duplicate
      ? mergedRegistrySource(sources, pin)
      : asRecord(sources[0]);
    if (
      registryRelativeTarball(source?.["tarball"], pin) &&
      !identifiesPublicNpm(id, source?.["registry"])
    )
      group.pin.unverifiedPnpmRegistry = true;
    // A peer with no resolution is as eligible as one with an empty map.
    for (const row of sources) group.sources.push(row);
  }
  const pins: PackagePin[] = [];
  for (const { pin, sources, repeated } of groups.values()) {
    if (mergedRegistrySource(sources, pin)) pins.push(pin);
    else if (repeated) skipped += repeated;
    else if (
      sources.includes(null) ||
      (sources.length > 1 &&
        sources.some((s) => mergedRegistrySource([s], pin)))
    )
      conflicts++;
  }
  if (conflicts) {
    if (!warn) throw new Error("Ambiguous pnpm release sources.");
    warn(`Ambiguous pnpm release sources, ${conflicts} skipped.`);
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
function mergedRegistrySource(sources: unknown[], pin: PackagePin) {
  const known: Record<string, string> = {};
  for (const source of sources) {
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
