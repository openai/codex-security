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

export function lockfileParser(
  path: string,
  warn?: (message: string) => void,
): Parser | undefined {
  const parser = parsers.get(posix.basename(path));
  const shard = /(?:^|\/)pnpm-lock\/shards\/packages\/[^/]+\.yaml$/u.test(path);
  if (!shard && parser !== pnpmPackages) return parser;
  const report = warn && ((message: string) => warn(`${path}: ${message}`));
  return (text) => pnpmPackages(text, shard, report);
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
  let block: string | undefined;
  for (const line of text.split(/\r?\n/u)) {
    const code = line.split("//", 1)[0]!.trim();
    if (!code) continue;
    if (code === ")") {
      if (!block) throw new Error("Unexpected closing parenthesis in go.mod.");
      block = undefined;
      continue;
    }
    const words = code.split(/\s+/u);
    const directive = block ?? words.shift()!;
    const value = words.join(" ").replace(/"([^"]*)"/gu, "$1");
    if (!block && value === "(") block = directive;
    else if (directive === "require") required.push(value);
    else if (directive === "exclude") excluded.add(value);
    else if (directive === "replace") {
      const [from, to, extra] = value.split(" => ");
      if (!from || !to || extra !== undefined)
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
