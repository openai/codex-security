import { basename, join } from "node:path";
import { SaxesParser } from "saxes";
import semverValid from "semver/functions/valid.js";
import { parse as toml } from "smol-toml";
import { parse as yaml } from "yaml";
import type { z } from "zod";
import { inventoryFiles } from "./component-plan.js";
import {
  affectedByOsvEntry,
  type osvLeadRecord,
} from "./exploitability/advisory.js";
import { pythonName } from "./exploitability/package.js";
import { readRegularInputFile } from "./prompt-files.js";
import { asRecord, isRecord } from "./record.js";
import { isWithin } from "./trusted-executable.js";

type Add = (
  ecosystem: string,
  name: string,
  version: string,
  via?: string,
) => void;
type Parser = (text: string, add: Add) => void;

// A framework may call one of its dependencies without the app importing it.
// These name-level hints cannot resolve extras, markers or workspace overrides.
function uvCallers(packages: unknown[]) {
  const via = new Map<string, string>();
  function track(pkg: Record<string, unknown>, caller: string) {
    const dependencies = pkg["dependencies"];
    if (!Array.isArray(dependencies)) return;
    for (const entry of dependencies) {
      const name = asRecord(entry)?.["name"];
      if (typeof name === "string" && !via.has(name)) via.set(name, caller);
    }
  }
  for (const pkg of packages) {
    if (!isRecord(pkg)) continue;
    const source = asRecord(pkg["source"]);
    if (source?.["editable"] === "." || source?.["virtual"] === ".")
      track(pkg, ".");
  }
  for (const pkg of packages) {
    if (
      isRecord(pkg) &&
      typeof pkg["name"] === "string" &&
      via.get(pkg["name"]) === "."
    )
      track(pkg, pkg["name"]);
  }
  return via;
}

function tomlPackages(text: string, add: Add) {
  const packages = toml(text)["package"];
  if (!Array.isArray(packages)) return;
  const via = uvCallers(packages);
  for (const pkg of packages) {
    if (!isRecord(pkg)) continue;
    const { name, version, source } = pkg;
    if (typeof name !== "string" || typeof version !== "string") continue;
    if (isRecord(source) && typeof source["registry"] === "string")
      add("PyPI", name, version, via.get(name));
    if (source === "registry+https://github.com/rust-lang/crates.io-index")
      add("crates.io", name, version);
  }
}

function npmDirect(importer: unknown) {
  const root = asRecord(importer);
  return new Set([
    ...Object.keys(asRecord(root?.["dependencies"]) ?? {}),
    ...Object.keys(asRecord(root?.["optionalDependencies"]) ?? {}),
  ]);
}

function npmLock(text: string, add: Add) {
  const lock: unknown = JSON.parse(text);
  if (!isRecord(lock) || !isRecord(lock["packages"])) return;
  const direct = npmDirect(lock["packages"][""]);
  for (const [key, pkg] of Object.entries(lock["packages"])) {
    if (!isRecord(pkg) || pkg["link"] || pkg["dev"]) continue;
    const name = key.match(/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/u)?.[1];
    if (
      name &&
      typeof pkg["version"] === "string" &&
      semverValid(pkg["version"])
    )
      add(
        "npm",
        typeof pkg["name"] === "string" ? pkg["name"] : name,
        pkg["version"],
        direct.has(name) ? "." : undefined,
      );
  }
}

function pnpmLock(text: string, add: Add) {
  const lock: unknown = yaml(text, { maxAliasCount: 0 });
  if (!isRecord(lock) || !isRecord(lock["packages"])) return;
  const direct = npmDirect(asRecord(lock["importers"])?.["."] ?? lock);
  for (const key of Object.keys(lock["packages"])) {
    const match = key.match(/^\/?((?:@[^/]+\/)?[^/@]+)@([^()]+)/u);
    if (match && semverValid(match[2]!))
      add("npm", match[1]!, match[2]!, direct.has(match[1]!) ? "." : undefined);
  }
}

function goModules(text: string, add: Add) {
  let block: string | undefined;
  const required = new Map<string, string>();
  const overridden = new Set<string>();
  for (const line of text.split("\n")) {
    const tokens = line.split("//")[0]!.trim().split(/\s+/u);
    if (tokens[0] === ")") block = undefined;
    const directive = block ?? tokens.shift();
    const [name, version] = tokens;
    if (name === "(") block = directive;
    else if (name && (directive === "replace" || directive === "exclude"))
      overridden.add(name);
    else if (name && version && directive === "require" && semverValid(version))
      required.set(name, version);
  }
  for (const [name, version] of required)
    if (!overridden.has(name)) add("Go", name, version);
}

// Read pins and local properties without loading parents, plugins or external entities.
function pom(text: string, add: Add) {
  const xml = new SaxesParser();
  const stack: string[] = [];
  const properties = new Map<string, string>();
  const dependencies: Map<string, string>[] = [];
  const isDependency = (path: string) =>
    /^project\/(?:dependencyManagement\/)?dependencies\/dependency$/u.test(
      path,
    );
  let value = "";
  xml.on("opentag", ({ name }) => {
    stack.push(name);
    if (isDependency(stack.join("/"))) dependencies.push(new Map());
    value = "";
  });
  xml.on("text", (part) => {
    value += part;
  });
  xml.on("closetag", () => {
    const name = stack.pop()!;
    const path = stack.join("/");
    if (path === "project/properties") properties.set(name, value.trim());
    if (isDependency(path)) dependencies.at(-1)!.set(name, value.trim());
    value = "";
  });
  xml.write(text).close();
  for (const fields of dependencies) {
    const group = fields.get("groupId");
    const artifact = fields.get("artifactId");
    const raw = fields.get("version");
    if (!group || !artifact || !raw || fields.get("scope") === "test") continue;
    const property = /^\$\{([^}]+)\}$/u.exec(raw)?.[1];
    const version = property ? properties.get(property) : raw;
    if (version && /^[\w.+-]+$/u.test(version))
      add("Maven", group + ":" + artifact, version);
  }
}

const parsers = new Map<string, Parser>([
  ["uv.lock", tomlPackages],
  ["Cargo.lock", tomlPackages],
  ["package-lock.json", npmLock],
  ["npm-shrinkwrap.json", npmLock],
  ["pnpm-lock.yaml", pnpmLock],
  ["go.mod", goModules],
  ["pom.xml", pom],
  [
    "gradle.lockfile",
    (text, add) => {
      for (const m of text.matchAll(/^([^:#\s]+:[^:\s]+):([^=\s]+)=/gmu))
        add("Maven", m[1]!, m[2]!);
    },
  ],
  [
    "requirements.txt",
    (text, add) => {
      for (const m of text.matchAll(
        /^[ \t]*([\w.-]+)(?:\[[\w,.-]+\])?[ \t]*==[ \t]*([\w.+!-]+)(?=[ \t;#\r\n]|$)/gmu,
      ))
        add("PyPI", m[1]!, m[2]!);
    },
  ],
]);

export function packageKey(name: string) {
  return name.startsWith("PyPI:") ? "PyPI:" + pythonName(name.slice(5)) : name;
}

export interface DependencyScope {
  paths: readonly string[];
  excludePaths: readonly string[];
  signal?: AbortSignal;
}

type Advisory = z.output<typeof osvLeadRecord>;
type Entry = NonNullable<Advisory["affected"]>[number];

function severity(record: Advisory, { entry }: Entry) {
  for (const data of [
    entry["database_specific"],
    record["database_specific"],
  ]) {
    if (isRecord(data) && typeof data["severity"] === "string")
      return data["severity"].toUpperCase();
  }
  return "UNRATED";
}

export async function dependencyInventory(
  repository: string,
  { paths, excludePaths, signal }: DependencyScope,
) {
  const include = (path: string, directory: boolean) =>
    (directory || parsers.has(basename(path))) &&
    !excludePaths.some((root) => isWithin(root, path)) &&
    (!paths.length ||
      paths.some(
        (root) => isWithin(root, path) || (directory && isWithin(path, root)),
      ));
  const manifests = await inventoryFiles(repository, signal, include);
  const releases = new Map<string, Map<string, Set<string>>>();
  const via = new Map<string, { manifest: string; importer: string }>();
  const summary = { manifests: 0, versions: 0, unparsed: 0, unresolved: 0 };
  for (const path of manifests) {
    signal?.throwIfAborted();
    if (!include(path, false)) continue;
    const text = await readRegularInputFile(join(repository, path), repository);
    summary.manifests++;
    try {
      parsers.get(basename(path))!(
        text,
        (ecosystem, name, version, importer) => {
          const key = packageKey(ecosystem + ":" + name);
          if (importer && (!via.has(key) || path === basename(path))) {
            via.set(key, { manifest: path, importer });
          }
          let versions = releases.get(key);
          if (!versions) releases.set(key, (versions = new Map()));
          let files = versions.get(version);
          if (!files) {
            versions.set(version, (files = new Set()));
            summary.versions++;
          }
          files.add(path);
        },
      );
    } catch {
      // A malformed manifest cannot disable the independent source review.
      summary.unparsed++;
    }
  }

  function match(record: Advisory, affected: Entry) {
    const { entry, symbols } = affected;
    const pkg = entry.package;
    if (!pkg) return;
    const versions = releases.get(packageKey(pkg.ecosystem + ":" + pkg.name));
    if (!versions) return;
    const priority = severity(record, affected);
    if (
      priority !== "CRITICAL" &&
      priority !== "HIGH" &&
      !(priority === "UNRATED" && symbols.length)
    )
      return;
    const matches = [];
    for (const [version, manifests] of versions) {
      const hit = affectedByOsvEntry(pkg.ecosystem, version, entry);
      if (hit) matches.push({ version, manifests: [...manifests] });
      if (hit === undefined) summary.unresolved++;
    }
    return matches.length ? { severity: priority, matches } : undefined;
  }
  return { via, match, summary, releases };
}
