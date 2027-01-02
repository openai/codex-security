import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { PackagePin } from "./validation/package.js";
import { composerRelease } from "./validation/composer-version.js";
import { goModule, packageRelease } from "./installed-metadata.js";
import { npmPackages, pnpmPackages } from "./locked-node.js";
import { asRecord } from "./record.js";

type Parser = (text: string) => PackagePin[];
type Skip = (pin: PackagePin, host: string) => void;

export const uvPackages = (text: string, skip?: Skip) =>
  tomlPackages(text, "PyPI", skip);

const parsers = new Map<string, Parser>([
  ["package-lock.json", npmPackages],
  ["npm-shrinkwrap.json", npmPackages],
  ["pnpm-lock.yaml", pnpmPackages],
  ["uv.lock", uvPackages],
  ["Cargo.lock", (text) => tomlPackages(text, "crates.io")],
  ["go.mod", goRequirements],
  ["composer.lock", composerPackages],
]);

// Recognize these names even when no parser is available so an empty result
// can report which lockfiles it skipped.
export const lockfileNames = new Set([
  ...parsers.keys(),
  "yarn.lock",
  "bun.lock",
  "bun.lockb",
  "poetry.lock",
  "Pipfile.lock",
  "pdm.lock",
  "pylock.toml",
  "gradle.lockfile",
  "Gemfile.lock",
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

// A workspace member, fork or private registry can reuse a public package name.
function tomlPackages(
  text: string,
  ecosystem: "PyPI" | "crates.io",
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
    let index;
    if (ecosystem === "PyPI") {
      const registry = asRecord(source)?.["registry"];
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

// The download counter identifies Packagist releases, including legacy HTTP
// entries. A local path override can retain that URL when it replaces dist.
function composerPackages(text: string) {
  const lock = asRecord(JSON.parse(text.replace(/^\uFEFF/u, "")));
  const lists = [lock?.["packages"], lock?.["packages-dev"] ?? []];
  if (!lists.every(Array.isArray))
    throw new Error("Expected Composer package lists.");
  const pins: PackagePin[] = [];
  for (const list of lists) {
    for (const row of list) {
      const pkg = asRecord(row) ?? {};
      const { name, version, dist, "notification-url": notify } = pkg;
      const release = typeof version === "string" && version.trim();
      if (typeof name !== "string" || !name.trim() || !release)
        throw new Error("Expected a Composer package with a name and version.");
      if (asRecord(dist)?.["type"] === "path") continue;
      if (
        (notify === "https://packagist.org/downloads/" ||
          notify === "http://packagist.org/downloads/") &&
        /^[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*$/iu.test(name) &&
        composerRelease.test(release)
      )
        pins.push({ ecosystem: "Packagist", name, version: release });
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
