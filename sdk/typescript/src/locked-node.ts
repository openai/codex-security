import { parseDocument } from "yaml";
import type { PackagePin } from "./dependency-leads.js";
import { packageRelease } from "./installed-metadata.js";
import { asRecord, isRecord } from "./record.js";

const pnpmShard = /(?:^|\/)pnpm-lock\/shards\/packages\/[^/]+\.yaml$/u;

export function isNodeLockfile(path: string): boolean {
  return (
    /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml)$/u.test(
      path,
    ) || pnpmShard.test(path)
  );
}

// Both managers can omit registry URLs. A file, Git checkout or arbitrary
// tarball can declare the same name and version as a published package.
function registryTarball(url: unknown) {
  return (
    url === undefined ||
    (typeof url === "string" && /^https?:\/\/[^/?#]+\/[^?#]+\/-\//u.test(url))
  );
}

function npmPackages(text: string) {
  const lock = asRecord(JSON.parse(text.replace(/^\uFEFF/u, "")));
  if (!lock) throw new Error("Expected an npm lockfile.");
  const pins: PackagePin[] = [];
  function read(entries: unknown, legacy: boolean) {
    if (!isRecord(entries)) throw new Error("Expected an npm package map.");
    for (const [path, pkg] of Object.entries(entries)) {
      if (!isRecord(pkg)) throw new Error("Expected an npm package record.");
      if (pkg["link"]) continue;
      // v2 and later include local workspaces and a second, legacy graph.
      const name = legacy
        ? path
        : /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/u.exec(path)?.[1];
      if (name && registryTarball(pkg["resolved"])) {
        const version = pkg["version"];
        const alias =
          typeof version === "string"
            ? /^npm:(.+)@([^@]+)$/u.exec(version)
            : null;
        pins.push(
          ...packageRelease("npm", {
            name: alias?.[1] ?? pkg["name"] ?? name,
            version: alias?.[2] ?? version,
          }),
        );
      }
      if (legacy && pkg["dependencies"]) read(pkg["dependencies"], true);
    }
  }
  if ("packages" in lock) read(lock["packages"], false);
  else if ("dependencies" in lock) read(lock["dependencies"], true);
  return pins;
}

function pnpmPackages(path: string, text: string) {
  // Only packages contains resolved releases. Importers and snapshots can
  // dwarf that section and repeat a version for every peer configuration.
  const shard = pnpmShard.test(path);
  const start = shard ? -1 : text.search(/^packages:/mu);
  if (start !== -1) {
    text = text.slice(start);
    const end = text.search(/\n[^\s#]/u);
    if (end !== -1) text = text.slice(0, end);
  }
  // YAML's pairwise duplicate-key check is quadratic on large package maps.
  const document = parseDocument(text, {
    schema: "failsafe",
    prettyErrors: false,
    uniqueKeys: false,
  });
  if (document.errors.length) throw document.errors[0];
  const lock = asRecord(document.toJS({ maxAliasCount: 0 }));
  if (!lock) throw new Error("Expected a pnpm lockfile.");
  const packages = shard ? lock : lock["packages"];
  if (packages === undefined) return [];
  if (!isRecord(packages)) throw new Error("Expected a pnpm package map.");
  const pins: PackagePin[] = [];
  for (const [id, entry] of Object.entries(packages)) {
    if (!isRecord(entry)) throw new Error("Expected a pnpm package record.");
    const resolution = asRecord(entry["resolution"]);
    if (
      resolution?.["type"] ||
      resolution?.["directory"] ||
      resolution?.["repo"] ||
      !registryTarball(resolution?.["tarball"])
    )
      continue;
    // pnpm 5 used /name/version; newer releases use name@version.
    const match = /^\/?((?:@[^/]+\/)?[^/@]+)[@/]([^(_]+)/u.exec(id);
    if (match)
      pins.push(
        ...packageRelease("npm", { name: match[1], version: match[2] }),
      );
  }
  return pins;
}

export function nodeLockedPackages(path: string, text: string): PackagePin[] {
  if (!isNodeLockfile(path)) return [];
  const pins = path.endsWith(".yaml")
    ? pnpmPackages(path, text)
    : npmPackages(text);
  return [
    ...new Map(pins.map((pin) => [pin.name + "@" + pin.version, pin])).values(),
  ];
}
