import { join, posix, sep } from "node:path";
import semverValid from "semver/functions/valid.js";
import { parse as parseToml } from "smol-toml";
import { normalizedScanRelativePath } from "./contract-values.js";
import type { InstalledPackage, PackagePin } from "./validation/package.js";
import { isPythonVersion } from "./validation/python-version.js";
import { asRecord } from "./record.js";

const packageNames = {
  npm: /^(?:@[\w.~-]+\/)?[\w~-][\w.~-]*$/u,
  "crates.io": /^[\w-]+$/u,
  PyPI: /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/iu,
};

export function packageRelease(
  ecosystem: keyof typeof packageNames,
  value: unknown,
): PackagePin[] {
  const pkg = asRecord(value);
  const name = pkg?.["name"];
  const version = pkg?.["version"];
  if (typeof name !== "string" || !packageNames[ecosystem].test(name))
    return [];
  if (typeof version !== "string") return [];
  const valid =
    ecosystem === "PyPI" ? isPythonVersion(version) : semverValid(version);
  if (!valid) return [];
  return [{ ecosystem, name, version: version.trim() }];
}

function distribution(text: string): PackagePin[] {
  // Stop at the first empty line before normalizing the headers. Email treats
  // CRLF, LF and CR as line endings, but Unicode separators as field content.
  const headers = text
    .split(/(?:^|\r?\n)[\r\n]|\r\r/u, 1)[0]!
    .replace(/\r\n?/gu, "\n")
    .replace(/\n[ \t]+/gu, " ");
  const name = /(?:^|\n)Name:([^\n]*)/iu.exec(headers)?.[1]?.trim();
  const version = /(?:^|\n)Version:([^\n]*)/iu.exec(headers)?.[1]?.trim();
  return packageRelease("PyPI", { name, version });
}

// PEP 610 records an installation's origin separately from its coordinates.
export function directUrlOrigin(
  text: string,
): "VCS checkout" | "editable install" | "unknown" | undefined {
  try {
    const origin = asRecord(JSON.parse(text.replace(/^\uFEFF/u, "")));
    const vcs = asRecord(origin?.["vcs_info"])?.["vcs"];
    if (typeof vcs === "string" && vcs) return "VCS checkout";
    const dir = asRecord(origin?.["dir_info"]);
    if (dir?.["editable"] === true) return "editable install";
    // Release wheels and non-editable build directories still count.
    if (dir && (dir["editable"] === undefined || dir["editable"] === false))
      return undefined;
    if (asRecord(origin?.["archive_info"])) return undefined;
  } catch {
    // An unreadable origin is different from an absent sidecar.
  }
  return "unknown";
}

export function goModule(pair: string): PackagePin | undefined {
  const match = /^([a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[\w.~-]+)*)\s+(v\S+)$/u.exec(
    pair,
  );
  if (match && semverValid(match[2]!))
    return { ecosystem: "Go", name: match[1]!, version: match[2]! };
}

type Metadata = Omit<InstalledPackage, "locations">;

// Go's module cache encodes capital letters as ! followed by lowercase.
function cachedGoModule(path: string) {
  const dir = posix
    .dirname(path)
    .replace(/!([a-z])/gu, (_, c: string) => c.toUpperCase());
  const at = dir.lastIndexOf("@");
  if (at === -1 || dir.indexOf("/", at) !== -1) return;
  return (text: string) => {
    const name = /^\s*module\s+"?([^"\s]+)"?/mu.exec(text)?.[1];
    if (!name || !dir.slice(0, at).endsWith("/" + name)) return [];
    const pin = goModule(name + " " + dir.slice(at + 1));
    return pin ? [pin] : [];
  };
}

function goModules(text: string, vendor: string): Metadata[] {
  const pins: Metadata[] = [];
  let pending:
    { original: string; pin: PackagePin; roots: string[] } | undefined;
  for (const line of text.split(/\r?\n/u)) {
    if (line.startsWith("# ")) {
      pending = undefined;
      const [left, right, extra] = line.slice(2).trim().split(" => ");
      const original = goModule(left!);
      if (!original || extra !== undefined) continue;
      const pin = right ? goModule(right) : original;
      if (pin) pending = { original: original.name, pin, roots: [] };
    } else if (
      pending &&
      (line === pending.original || line.startsWith(pending.original + "/")) &&
      normalizedScanRelativePath(line) === line
    ) {
      // Unused requirements have headers too. Vendored imports retain the
      // original module path even when the installed code is a replacement.
      pending.roots.push(posix.join(vendor, line));
      if (pending.roots.length === 1)
        pins.push({ ...pending.pin, roots: pending.roots });
    }
  }
  return pins;
}

export function installedMetadata(
  relative: string,
  externalRoot?: string,
): ((text: string) => Metadata[]) | undefined {
  if (/(?:^|\/)vendor\/modules\.txt$/u.test(relative))
    return (text) => goModules(text, posix.dirname(relative));
  // The selected directory may itself be node_modules or a cache root.
  const path = externalRoot
    ? join(externalRoot, relative).split(sep).join("/")
    : relative;
  if (externalRoot && path.endsWith("/go.mod")) return cachedGoModule(path);
  if (
    /(?:^|\/)(?:node_modules|vendor)\/(?:@[^/]+\/)?[^@./][^/]*\/package\.json$/u.test(
      path,
    )
  )
    return (text) =>
      packageRelease("npm", JSON.parse(text.replace(/^\uFEFF/u, "")));
  if (
    /(?:^|\/)[^/]+\.(?:dist-info\/METADATA|egg-info\/(?:PKG-INFO|METADATA))$/u.test(
      path,
    )
  )
    return distribution;
  if (
    /(?:^|\/)(?:vendor|registry\/src\/[^/]+)\/[^/]+\/Cargo\.toml$/u.test(path)
  )
    return (text) => packageRelease("crates.io", parseToml(text)["package"]);
}
