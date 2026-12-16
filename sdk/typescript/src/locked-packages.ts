import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { PackagePin } from "./dependency-leads.js";
import { goModule, packageRelease } from "./installed-metadata.js";
import { isNodeLockfile, nodeLockedPackages } from "./locked-node.js";
import { asRecord } from "./record.js";

export function isLockfile(path: string): boolean {
  return (
    /(?:^|\/)(?:uv\.lock|Cargo\.lock|go\.mod)$/u.test(path) ||
    isNodeLockfile(path)
  );
}

export function lockedPackages(path: string, text: string): PackagePin[] {
  switch (posix.basename(path)) {
    case "uv.lock":
      return tomlPackages(text, "PyPI");
    case "Cargo.lock":
      return tomlPackages(text, "crates.io");
    case "go.mod":
      return goRequirements(text);
    default:
      return nodeLockedPackages(path, text);
  }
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
