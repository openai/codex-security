import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { PackagePin } from "./validation/package.js";
import { goModule, packageRelease } from "./installed-metadata.js";
import { npmPackages, pnpmPackages, yarnPackages } from "./locked-node.js";
import { asRecord, isRecord } from "./record.js";

type Warn = (message: string) => void;
type Parser = (text: string, warn?: Warn) => PackagePin[];
type Skip = (pin: PackagePin, host: string) => void;

type PythonParser = (text: string, skip?: Skip) => PackagePin[];
const pythonParsers = new Map<string, PythonParser>([
  ["uv.lock", (text, skip) => tomlPackages(text, "uv", skip)],
  ["poetry.lock", (text, skip) => tomlPackages(text, "poetry", skip)],
  ["Pipfile.lock", pipenvPackages],
]);

const parsers = new Map<string, Parser>([
  ["package-lock.json", npmPackages],
  ["npm-shrinkwrap.json", npmPackages],
  ["pnpm-lock.yaml", (text, warn) => pnpmPackages(text, false, warn)],
  ["yarn.lock", yarnPackages],
  ["Cargo.lock", (text) => tomlPackages(text, "cargo")],
  ["go.mod", goRequirements],
]);

// Recognize these names even when no parser is available so an empty result
// can report which lockfiles it skipped.
export const lockfileNames = new Set([
  ...parsers.keys(),
  ...pythonParsers.keys(),
  "bun.lock",
  "bun.lockb",
  "pdm.lock",
  "pylock.toml",
  "gradle.lockfile",
  "Gemfile.lock",
  "composer.lock",
  "packages.lock.json",
]);

export function isPythonLockfile(path: string) {
  return pythonParsers.has(posix.basename(path));
}

export function lockfileParser(
  path: string,
  warn?: Warn,
  skip?: Skip,
): ((text: string) => PackagePin[]) | undefined {
  const name = posix.basename(path);
  const python = pythonParsers.get(name);
  if (python) return (text) => python(text, skip);
  const parser: Parser | undefined =
    /(?:^|\/)pnpm-lock\/shards\/packages\/[^/]+\.yaml$/u.test(path)
      ? (text, warn) => pnpmPackages(text, true, warn)
      : parsers.get(name);
  if (!parser || !warn) return parser;
  return (text) => parser(text, (message) => warn(`${path}: ${message}`));
}

export function isLockfile(path: string): boolean {
  return (
    lockfileParser(path) !== undefined || posix.basename(path) === "pom.xml"
  );
}

// A workspace member, fork or private registry can reuse a public package name.
function tomlPackages(
  text: string,
  format: "uv" | "poetry" | "cargo",
  skip?: Skip,
) {
  const rows = parseToml(text)["package"];
  if (!Array.isArray(rows))
    throw new Error("Expected lockfile package tables.");
  const pins: PackagePin[] = [];
  for (const row of rows) {
    const pkg = asRecord(row);
    if (!pkg) throw new Error("Expected a lockfile package table.");
    const source = pkg["source"];
    if (format === "cargo") {
      if (
        source !== "registry+https://github.com/rust-lang/crates.io-index" &&
        source !== "sparse+https://index.crates.io/"
      )
        continue;
      const [pin] = packageRelease("crates.io", pkg);
      if (!pin) throw new Error("Expected an exact registry package release.");
      pins.push(pin);
    } else if (format === "uv") {
      const registry = asRecord(source)?.["registry"];
      if (registry !== undefined)
        pins.push(...pythonRelease(pkg, registry, skip));
    } else if (source === undefined) {
      // Only Poetry omits the source for PyPI. Other indexes are "legacy".
      pins.push(...pythonRelease(pkg, "https://pypi.org/simple", skip));
    } else if (isRecord(source) && source["type"] === "legacy") {
      pins.push(...pythonRelease(pkg, source["url"], skip));
    }
  }
  return pins;
}

function pythonRelease(pkg: unknown, registry: unknown, skip?: Skip) {
  if (typeof registry !== "string") throw new Error("Expected a registry URL.");
  const [pin] = packageRelease("PyPI", pkg);
  if (!pin) throw new Error("Expected an exact registry package release.");
  // A mirror and a private Python index look identical in a lockfile.
  if (/^https:\/\/pypi\.(?:python\.)?org\/simple\/?$/u.test(registry))
    return [pin];
  skip?.(pin, URL.parse(registry)?.host || "unknown");
  return [];
}

function pipenvPackages(text: string, skip?: Skip) {
  const { _meta, ...categories } = JSON.parse(text);
  const sources = _meta?.sources;
  if (!Array.isArray(sources)) throw new Error("Expected Pipenv sources.");
  const indexes = new Map<string, string>();
  for (const { name, url } of sources) {
    if (typeof name !== "string" || typeof url !== "string")
      throw new Error("Expected a named Pipenv source.");
    indexes.set(name, indexes.has(name) ? "" : url);
  }
  const defaultIndex = sources.length === 1 ? sources[0].name : undefined;
  const pins: PackagePin[] = [];
  for (const category of Object.values(categories)) {
    if (!isRecord(category)) throw new Error("Expected a Pipenv category.");
    for (const [name, pkg] of Object.entries(category)) {
      if (!isRecord(pkg)) throw new Error("Expected a Pipenv package.");
      if (
        ["git", "hg", "svn", "bzr", "path", "file", "url"].some(
          (key) => key in pkg,
        )
      )
        continue;
      const version = pkg["version"];
      if (typeof version !== "string" || !version.startsWith("=="))
        throw new Error("Expected an exact Pipenv version.");
      // Never fall back to the first source for an unresolved index name.
      const index = "index" in pkg ? pkg["index"] : defaultIndex;
      const registry =
        typeof index === "string" ? indexes.get(index) : undefined;
      const pin = { name, version: version.slice(2) };
      pins.push(...pythonRelease(pin, registry ?? "", skip));
    }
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
function goRequirements(text: string, warn?: Warn) {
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
