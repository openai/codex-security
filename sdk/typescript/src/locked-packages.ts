import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { PackagePin } from "./dependency-leads.js";
import { goModule, packageRelease } from "./installed-metadata.js";
import { npmPackages, pnpmPackages } from "./locked-node.js";
import { asRecord } from "./record.js";

type Parser = (text: string) => PackagePin[];

const parsers = new Map<string, Parser>([
  ["package-lock.json", npmPackages],
  ["npm-shrinkwrap.json", npmPackages],
  ["pnpm-lock.yaml", pnpmPackages],
  ["uv.lock", (text) => tomlPackages(text, "PyPI")],
  ["Cargo.lock", (text) => tomlPackages(text, "crates.io")],
  ["go.mod", goRequirements],
]);
export const lockfileNames = [...parsers.keys()];

export function lockfileParser(path: string): Parser | undefined {
  if (/(?:^|\/)pnpm-lock\/shards\/packages\/[^/]+\.yaml$/u.test(path))
    return (text) => pnpmPackages(text, true);
  return parsers.get(posix.basename(path));
}

export function isLockfile(path: string): boolean {
  return lockfileParser(path) !== undefined;
}

// A workspace member, fork or private registry can reuse a public package name.
function tomlPackages(text: string, ecosystem: "PyPI" | "crates.io") {
  const rows = parseToml(text)["package"];
  if (!Array.isArray(rows))
    throw new Error("Expected lockfile package tables.");
  const pins: PackagePin[] = [];
  for (const row of rows) {
    const pkg = asRecord(row);
    if (!pkg) throw new Error("Expected a lockfile package table.");
    const source = pkg["source"];
    if (ecosystem === "PyPI") {
      const registry = asRecord(source)?.["registry"];
      if (
        registry !== "https://pypi.org/simple" &&
        registry !== "https://pypi.org/simple/"
      )
        continue;
    } else if (
      source !== "registry+https://github.com/rust-lang/crates.io-index" &&
      source !== "sparse+https://index.crates.io/"
    )
      continue;
    const [pin] = packageRelease(ecosystem, pkg);
    if (!pin) throw new Error("Expected an exact registry package release.");
    pins.push(pin);
  }
  return pins;
}

// Resolve directives after parsing the whole module. A replacement may follow
// its requirement, and an exact replacement takes precedence over a wildcard.
function goRequirements(text: string) {
  const required: string[] = [];
  const excluded = new Set<string>();
  const replacements = new Map<string, string>();
  // Quoted local paths can contain // and =>. Reject unterminated strings
  // at their opening quote rather than retrying at each escaped quote.
  const tokens = /\/\/|"((?:\\.|[^"\\])*)"|"|(?:[^\s"/]|\/(?!\/))+/gu;
  let block: string | undefined;
  for (const line of text.split(/\r?\n/u)) {
    const words: string[] = [];
    for (const [word, quoted] of line.matchAll(tokens)) {
      if (word === "//") break;
      if (word === '"') throw new Error("Unclosed quote in go.mod.");
      words.push(quoted ?? word);
    }
    if (!words.length) continue;
    if (words.length === 1 && words[0] === ")") {
      if (!block) throw new Error("Unexpected closing parenthesis in go.mod.");
      block = undefined;
      continue;
    }
    const directive = block ?? words.shift()!;
    const value = words.join(" ");
    if (!block && value === "(") block = directive;
    else if (directive === "require") required.push(value);
    else if (directive === "exclude") excluded.add(value);
    else if (directive === "replace") {
      const separator = words.indexOf("=>");
      const from = words.slice(0, separator).join(" ");
      const to = words.slice(separator + 1).join(" ");
      if (separator < 0 || !from || !to || words.includes("=>", separator + 1))
        throw new Error("Invalid go.mod replacement.");
      replacements.set(from, to);
    }
  }
  if (block) throw new Error("Unclosed go.mod directive.");

  const pins: PackagePin[] = [];
  for (const pair of required) {
    if (excluded.has(pair)) continue;
    const replacement =
      replacements.get(pair) ?? replacements.get(pair.split(" ", 1)[0]!);
    // A local replacement does not establish a version. Never follow its path.
    if (
      replacement &&
      /^(?:\.\.?(?:[/\\]|$)|[/\\]|[A-Za-z]:[/\\])/u.test(replacement)
    )
      continue;
    const pin = goModule(replacement ?? pair);
    if (!pin) throw new Error("Invalid go.mod module release.");
    pins.push(pin);
  }
  return pins;
}
