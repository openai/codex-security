import { basename, join } from "node:path";
import { SaxesParser } from "saxes";
import semverValid from "semver/functions/valid.js";
import { parse as toml } from "smol-toml";
import { parse as yaml } from "yaml";
import { inventoryFiles } from "./component-plan.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import {
  affectedByOsvEntry,
  affectedSymbols,
  osvLeadRecord,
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

function packageKey(ecosystem: string, name: string) {
  return ecosystem + ":" + (ecosystem === "PyPI" ? pythonName(name) : name);
}

type Importer = { manifest: string; importer: string };

export interface DependencyScope {
  paths: readonly string[];
  excludePaths: readonly string[];
  signal?: AbortSignal;
}

async function dependencyInventory(
  repository: string,
  { paths, excludePaths, signal }: DependencyScope,
) {
  function include(path: string, directory: boolean) {
    if (!directory && !parsers.has(basename(path))) return false;
    if (excludePaths.some((root) => isWithin(root, path))) return false;
    if (!paths.length) return true;
    // Walk through parent directories to reach a selected path.
    return paths.some(
      (root) => isWithin(root, path) || (directory && isWithin(path, root)),
    );
  }

  const manifests = await inventoryFiles(repository, signal, include);
  const releases = new Map<string, Map<string, Set<string>>>();
  const via = new Map<string, Importer>();
  const summary = { manifests: 0, versions: 0, unparsed: 0, unresolved: 0 };

  for (const path of manifests) {
    signal?.throwIfAborted();
    // Git inventory resolves directory links. Check the canonical path against scope too.
    if (!include(path, false)) continue;
    summary.manifests++;
    const parse = parsers.get(basename(path))!;
    const text = await readRegularInputFile(join(repository, path), repository);
    const add: Add = (ecosystem, name, version, importer) => {
      const key = packageKey(ecosystem, name);
      if (importer && (!via.has(key) || path === basename(path))) {
        via.set(key, { manifest: path, importer });
      }
      let versions = releases.get(key);
      if (!versions) {
        versions = new Map();
        releases.set(key, versions);
      }
      let files = versions.get(version);
      if (!files) {
        files = new Set();
        versions.set(version, files);
        summary.versions++;
      }
      files.add(path);
    };
    try {
      parse(text, add);
    } catch {
      // A malformed manifest cannot disable the independent source review.
      summary.unparsed++;
    }
  }
  return { releases, via, summary };
}

// Decode one line at a time so large databases need no second copy in memory.
function* advisoryLines(bytes: Buffer) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let start = 0;
  let line = 0;
  while (start < bytes.length) {
    line++;
    const newline = bytes.indexOf(10, start);
    const end = newline < 0 ? bytes.length : newline;
    const row = decoder.decode(bytes.subarray(start, end)).trim();
    start = end + 1;
    if (!row) continue;
    try {
      yield osvLeadRecord.parse(JSON.parse(row));
    } catch (cause) {
      throw new ConfigurationError(
        `Invalid OSV record on line ${line}: ${errorMessage(cause)}`,
        { cause },
      );
    }
  }
}

function* dependencyMatches(
  bytes: Buffer,
  { releases, summary }: Awaited<ReturnType<typeof dependencyInventory>>,
) {
  for (const record of advisoryLines(bytes)) {
    if (record.withdrawn) continue;
    const selected = [];
    for (const entry of record.affected ?? []) {
      if (!entry.package) continue;
      const { ecosystem, name } = entry.package;
      const key = packageKey(ecosystem, name);
      const versions = releases.get(key);
      if (!versions) continue;
      const severity = (
        entry.database_specific?.severity ??
        record.database_specific?.severity ??
        "UNRATED"
      ).toUpperCase();
      const symbols = affectedSymbols(entry);
      if (
        severity !== "CRITICAL" &&
        severity !== "HIGH" &&
        !(severity === "UNRATED" && symbols.length)
      )
        continue;
      const matches = [];
      for (const [version, manifests] of versions) {
        const hit = affectedByOsvEntry(ecosystem, version, entry);
        if (hit) matches.push({ version, manifests: [...manifests] });
        if (hit === undefined) summary.unresolved++;
      }
      if (matches.length)
        selected.push({ key, affected: { severity, matches, symbols } });
    }
    for (const [key, entries] of Map.groupBy(selected, (entry) => entry.key)) {
      yield { key, record, affected: entries.map((entry) => entry.affected) };
    }
  }
}

export interface DependencyAlert {
  ruleId: string;
  message: { text: string };
  properties: {
    package: string;
    via: Importer | undefined;
    advisories: unknown[];
  };
}

export async function dependencyReport(
  bytes: Buffer,
  repository: string,
  scope: DependencyScope,
) {
  const inventory = await dependencyInventory(repository, scope);
  // Group aliases only when they affect the same package and versions.
  const results = new Map<string, DependencyAlert>();
  for (const { key, record, affected } of dependencyMatches(bytes, inventory)) {
    const ids = [record.id, ...record.aliases].sort();
    const ruleId =
      ids.find((id) => id.startsWith("CVE-")) ??
      ids.find((id) => id.startsWith("GHSA-")) ??
      record.id;
    const versions = new Set<string>();
    for (const { matches } of affected) {
      for (const { version } of matches) versions.add(version);
    }
    const group = JSON.stringify([key, [...versions].sort(), ruleId]);
    const result = results.get(group) ?? {
      ruleId,
      message: { text: record.summary || `${ruleId} affects ${key}` },
      properties: { package: key, via: inventory.via.get(key), advisories: [] },
    };
    result.properties.advisories.push({
      id: record.id,
      aliases: record.aliases,
      details: record.details,
      affected,
    });
    results.set(group, result);
  }
  return {
    alerts: [...results.values()],
    dependencies: inventory.summary,
  };
}
