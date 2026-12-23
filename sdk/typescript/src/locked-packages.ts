import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { PackagePin } from "./dependency-leads.js";
import { goModule, packageRelease } from "./installed-metadata.js";
import { npmPackages, pnpmPackages } from "./locked-node.js";
import { asRecord } from "./record.js";

type Parser = (text: string) => PackagePin[];
type Skip = (pin: PackagePin, index: string) => void;

const uvPackages = (text: string, skip?: Skip) =>
  tomlPackages(text, "PyPI", skip);
const parsers = new Map<string, Parser>([
  ["package-lock.json", npmPackages],
  ["npm-shrinkwrap.json", npmPackages],
  ["pnpm-lock.yaml", pnpmPackages],
  ["uv.lock", uvPackages],
  ["Cargo.lock", (text) => tomlPackages(text, "crates.io")],
  ["go.mod", goRequirements],
]);
export const lockfileNames = [...parsers.keys()];

export function lockfileParser(
  path: string,
  warn?: (message: string) => void,
  skip?: Skip,
): Parser | undefined {
  const parser = parsers.get(posix.basename(path));
  if (parser === uvPackages) return (text) => uvPackages(text, skip);
  const shard = /(?:^|\/)pnpm-lock\/shards\/packages\/[^/]+\.yaml$/u.test(path);
  if (!shard && parser !== pnpmPackages) return parser;
  const report = warn && ((message: string) => warn(`${path}: ${message}`));
  return (text) => pnpmPackages(text, shard, report);
}

export function isLockfile(path: string): boolean {
  return lockfileParser(path) !== undefined;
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
    const [pin] = packageRelease(ecosystem, pkg);
    if (ecosystem === "PyPI") {
      const registry = asRecord(source)?.["registry"];
      if (
        registry !== "https://pypi.org/simple" &&
        registry !== "https://pypi.org/simple/" &&
        registry !== "https://pypi.python.org/simple" &&
        registry !== "https://pypi.python.org/simple/"
      ) {
        // In a lockfile, a mirror of PyPI looks the same as a private index.
        if (pin && typeof registry === "string") skip?.(pin, registry);
        continue;
      }
    } else if (
      source !== "registry+https://github.com/rust-lang/crates.io-index" &&
      source !== "sparse+https://index.crates.io/"
    )
      continue;
    if (!pin) throw new Error("Expected an exact registry package release.");
    pins.push(pin);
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
function goRequirements(text: string) {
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
  for (const pair of required) {
    if (excluded.has(pair)) continue;
    const replacement = exact.get(pair) ?? wildcard.get(pair.split(" ", 1)[0]!);
    // A single replacement operand is a local directory. Never follow it.
    if (replacement?.length === 1) continue;
    const pin = goModule(replacement?.join(" ") ?? pair);
    if (!pin) throw new Error("Invalid go.mod module release.");
    pins.push(pin);
  }
  return pins;
}
