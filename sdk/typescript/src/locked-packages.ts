import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { PackagePin } from "./dependency-leads.js";
import { mavenRelease } from "./installed-maven.js";
import { goModule, packageRelease } from "./installed-metadata.js";
import {
  bunPackages,
  npmPackages,
  pnpmPackages,
  yarnPackages,
} from "./locked-node.js";
import { asRecord } from "./record.js";

type Parser = (text: string) => PackagePin[];
type Skip = (pin: PackagePin, host: string) => void;

export function pythonPackages(text: string, skip?: Skip) {
  // Pipfile.lock is JSON. The others are TOML, and pylock.toml uses "packages".
  if (text.startsWith("{"))
    return registryPackages(pipenvRows(text), "PyPI", skip);
  const lock = parseToml(text);
  return registryPackages(lock["package"] ?? lock["packages"], "PyPI", skip);
}

const parsers = new Map<string, Parser>([
  ["package-lock.json", npmPackages],
  ["npm-shrinkwrap.json", npmPackages],
  ["pnpm-lock.yaml", pnpmPackages],
  ["yarn.lock", yarnPackages],
  ["bun.lock", bunPackages],
  ["uv.lock", pythonPackages],
  ["poetry.lock", pythonPackages],
  ["pdm.lock", pythonPackages],
  ["pylock.toml", pythonPackages],
  ["Pipfile.lock", pythonPackages],
  [
    "Cargo.lock",
    (text) => registryPackages(parseToml(text)["package"], "crates.io"),
  ],
  ["go.mod", goRequirements],
  ["gradle.lockfile", gradlePackages],
]);

// Recognize these names even when no parser is available so an empty result
// can report which lockfiles it skipped.
export const lockfileNames = new Set([
  ...parsers.keys(),
  "bun.lockb",
  "Gemfile.lock",
  "composer.lock",
  "packages.lock.json",
]);

export function lockfileParser(
  path: string,
  warn?: (message: string) => void,
): Parser | undefined {
  const parser = parsers.get(posix.basename(path));
  const shard = /(?:^|\/)pnpm-lock\/shards\/packages\/[^/]+\.yaml$/u.test(path);
  if (!shard && parser !== pnpmPackages && parser !== goRequirements)
    return parser;
  const report = warn && ((message: string) => warn(`${path}: ${message}`));
  if (parser === goRequirements) return (text) => goRequirements(text, report);
  return (text) => pnpmPackages(text, shard, report);
}

export function isLockfile(path: string): boolean {
  return (
    lockfileParser(path) !== undefined || posix.basename(path) === "pom.xml"
  );
}

// Give Pipenv's entries the same fields as the other Python lockfiles.
function pipenvRows(text: string) {
  const { _meta: meta, ...categories } = JSON.parse(text);
  const sources: { name: string; url: string }[] = meta.sources;
  return Object.values<Record<string, Record<string, string>>>(
    categories,
  ).flatMap((category) =>
    Object.entries(category).map(([name, pkg]) => ({
      ...pkg,
      name,
      version: pkg["version"]?.replace(/^==/u, ""),
      // Packages that don't name an index come from the first source.
      index: (sources.find((s) => s.name === pkg["index"]) ?? sources[0])?.url,
    })),
  );
}

function pythonIndex(pkg: Record<string, unknown>) {
  // uv always records a source. Poetry leaves it out for PyPI and calls any
  // other index "legacy".
  if ("source" in pkg) {
    const source = asRecord(pkg["source"]);
    return source?.["type"] === "legacy" ? source["url"] : source?.["registry"];
  }
  // The others add one of these fields when a package isn't from an index.
  const direct = /^(?:git|hg|svn|bzr|vcs|path|file|directory|url|archive)$/u;
  if (!Object.keys(pkg).some((key) => direct.test(key)))
    return pkg["index"] ?? "https://pypi.org/simple";
}

// A workspace member, fork or private registry can reuse a public package name.
function registryPackages(
  rows: unknown,
  ecosystem: "PyPI" | "crates.io",
  skip?: Skip,
) {
  if (!Array.isArray(rows))
    throw new Error("Expected lockfile package tables.");
  const pins: PackagePin[] = [];
  for (const row of rows) {
    const pkg = asRecord(row);
    if (!pkg) throw new Error("Expected a lockfile package table.");
    const source = pkg["source"];
    let index;
    if (ecosystem === "PyPI") {
      const registry = pythonIndex(pkg);
      if (registry === undefined) continue;
      if (typeof registry !== "string")
        throw new Error("Expected a registry URL.");
      // A mirror and a private Python index look identical in a lockfile.
      if (!/^https:\/\/pypi\.(?:python\.)?org\/simple\/?$/u.test(registry))
        index = registry;
    } else if (
      source !== "registry+https://github.com/rust-lang/crates.io-index" &&
      source !== "sparse+https://index.crates.io/"
    )
      continue;
    const [pin] = packageRelease(ecosystem, pkg);
    if (!pin) throw new Error("Expected an exact registry package release.");
    if (index === undefined) pins.push(pin);
    else skip?.(pin, URL.parse(index)?.host || "unknown");
  }
  return pins;
}

function gradlePackages(text: string) {
  const pins: PackagePin[] = [];
  for (const line of text.split(/\r?\n/u)) {
    // The last line lists configurations without dependencies.
    if (!line || line.startsWith("#") || line.startsWith("empty=")) continue;
    const match = /^([^:]+):([^:]+):([^=]+)=/u.exec(line);
    if (!match) throw new Error("Expected a locked Gradle module.");
    pins.push(...mavenRelease(match[1], match[2], match[3]));
  }
  return pins;
}

// Only a quote at the start of a token opens a string. Keep the quotes
// until we distinguish literal text from comments, parentheses and arrows.
function goWords(line: string) {
  const punctuation = "()[]{},";
  const words: string[] = [];
  for (let i = 0; i < line.length;) {
    if (line.startsWith("//", i)) break;
    const start = i;
    const first = line[i++]!;
    if (/\s/u.test(first)) continue;
    if (first === '"') {
      while (i < line.length && line[i] !== '"') i += line[i] === "\\" ? 2 : 1;
      if (i >= line.length) throw new Error("Unclosed quote in go.mod.");
      i++;
    } else if (!punctuation.includes(first)) {
      while (
        i < line.length &&
        !punctuation.includes(line[i]!) &&
        !/\s/u.test(line[i]!) &&
        !line.startsWith("//", i)
      ) {
        if (line[i] === '"') throw new Error("Invalid quote in go.mod.");
        i++;
      }
    }
    words.push(line.slice(start, i));
  }
  return words;
}

// Go module paths and versions can themselves be quoted. Decode escapes
// before matching a requirement to its replacement or exclusion.
function goArgument(word: string) {
  if (!word.startsWith('"')) return word;
  return word
    .slice(1, -1)
    .replace(
      /\\(x[\da-fA-F]{2}|u[\da-fA-F]{4}|U[\da-fA-F]{8}|[0-3][0-7]{2}|.)/gsu,
      (_, code: string) => {
        if (code.length === 1) {
          const index = 'abfnrtv\\"'.indexOf(code);
          if (index !== -1) return '\x07\b\f\n\r\t\v\\"'[index]!;
        } else if (code.length >= 3) {
          const point = /^[0-3]/u.test(code)
            ? parseInt(code, 8)
            : parseInt(code.slice(1), 16);
          if (point < 0xd800 || point > 0xdfff)
            return String.fromCodePoint(point);
        }
        throw new Error("Invalid escape in go.mod.");
      },
    );
}

// Resolve directives after parsing the whole module. A replacement may follow
// its requirement, and an exact replacement takes precedence over a wildcard.
function goRequirements(text: string, warn?: (message: string) => void) {
  const required: string[] = [];
  const excluded = new Set<string>();
  const exact = new Map<string, string[]>();
  const wildcard = new Map<string, string[]>();
  let block: string | undefined;
  for (const line of text.split(/\r?\n/u)) {
    const words = goWords(line);
    if (!words.length) continue;
    if (words.length === 1 && words[0] === ")") {
      if (!block) throw new Error("Unexpected closing parenthesis in go.mod.");
      block = undefined;
      continue;
    }
    const directive = block ?? words.shift()!;
    if (directive.startsWith('"')) throw new Error("Invalid go.mod directive.");
    if (!block && words[0] === "(") {
      if (words.length === 2 && words[1] === ")") continue;
      if (words.length !== 1) throw new Error("Invalid go.mod directive.");
      block = directive;
    } else if (directive === "require" || directive === "exclude") {
      if (words.length !== 2) throw new Error("Invalid go.mod module release.");
      const pair = words.map(goArgument).join(" ");
      if (directive === "require") required.push(pair);
      else excluded.add(pair);
    } else if (directive === "replace") {
      const arrow = words.indexOf("=>");
      if ((arrow !== 1 && arrow !== 2) || words.lastIndexOf("=>") !== arrow)
        throw new Error("Invalid go.mod replacement.");
      const from = words.slice(0, arrow).map(goArgument);
      const to = words.slice(arrow + 1).map(goArgument);
      // A lockfile may come from a different OS than the scanner.
      const local = /^(?:\.\.?(?:[/\\]|$)|[/\\]|[A-Za-z]:)/u.test(to[0] ?? "");
      if (from.includes("") || to.includes("") || to.length !== (local ? 1 : 2))
        throw new Error("Invalid go.mod replacement.");
      if (arrow === 1) wildcard.set(from[0]!, to);
      else exact.set(from.join(" "), to);
    }
  }
  if (block) throw new Error("Unclosed go.mod directive.");

  const pins: PackagePin[] = [];
  let skipped = 0;
  for (const pair of required) {
    if (excluded.has(pair)) continue;
    const replacement = exact.get(pair) ?? wildcard.get(pair.split(" ", 1)[0]!);
    // A single replacement operand is a local directory. Never follow it.
    if (replacement?.length === 1) continue;
    // Validate the path and version even without a downloadable domain.
    // A go.work replacement could point to a different published release.
    if (
      !replacement &&
      /^[^\s./]+[\s/]/u.test(pair) &&
      goModule("example.org/" + pair)
    ) {
      skipped++;
      continue;
    }
    const pin = goModule(replacement?.join(" ") ?? pair);
    if (!pin) throw new Error("Invalid go.mod module release.");
    pins.push(pin);
  }
  if (skipped)
    warn?.(
      `Skipped ${skipped} requirement${skipped === 1 ? "" : "s"} without a downloadable module path. Check go.work for replacements.`,
    );
  return pins;
}
