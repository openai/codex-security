import { z } from "zod";
import { CodexSecurityError } from "../errors.js";

export const cveIdSchema = z.string().regex(/^CVE-\d{4}-\d{4,}$/u);

export function parseSubject(subject: string) {
  const id = subject.trim().toUpperCase();
  return cveIdSchema.validate(id)
    ? { kind: "advisory" as const, id }
    : { kind: "package" as const, ...parseDependencyPackage(subject) };
}

export function investigationSubject(
  subject: string,
  description: string | undefined,
  cliName: string,
) {
  const parsed = parseSubject(subject);
  if (parsed.kind === "advisory" && description === undefined)
    return { cve: parsed.id };
  if (parsed.kind === "package" && description?.trim())
    return {
      hypothesis: { package: subject.trim(), description: description.trim() },
    };
  throw new CodexSecurityError(
    `Supply a CVE ID or a package with a vulnerability description. For example, ${cliName} validate --package npm:example "Potential issue in decode".`,
  );
}

export interface DependencyPackage {
  ecosystem: string;
  name: string;
}

export const packagePin = z.object({
  ecosystem: z.enum(["npm", "PyPI", "Go", "crates.io", "Maven"]),
  name: z.string().trim().min(1),
  version: z.string().trim().min(1),
});
export type PackagePin = z.infer<typeof packagePin> & {
  unverifiedPnpmRegistry?: true;
};
export type InstalledPackage = PackagePin & {
  locations: string[];
  roots?: string[];
  lockfiles?: string[];
};

// In these case-insensitive registries, each match is equivalent to one
// hyphen. A hyphen matches only itself on NuGet and Packagist.
const nameSeparators = new Map([
  ["PyPI", /[-_.]+/gu],
  ["crates.io", /[-_]/gu],
  ["NuGet", /-/gu],
  ["Packagist", /-/gu],
]);

export function nameSeparator(ecosystem = "") {
  return nameSeparators.get(osvBaseEcosystem(ecosystem));
}

function canonicalName(name: string, ecosystem: string | undefined) {
  const separator = nameSeparator(ecosystem);
  return separator ? name.replace(separator, "-").toLowerCase() : name;
}

// Match aliases without changing the installed names used in reports.
export function advisoryKey({ ecosystem, name }: DependencyPackage) {
  return JSON.stringify([ecosystem, canonicalName(name, ecosystem)]);
}

export function pythonName(name: string) {
  return canonicalName(name, "PyPI");
}

// Reports preserve the installed spelling except for PyPI distributions.
export function packageLabel({ ecosystem, name }: DependencyPackage) {
  return ecosystem + ":" + (ecosystem === "PyPI" ? pythonName(name) : name);
}

export function packageKey({ ecosystem, name }: DependencyPackage) {
  // Cargo keeps separate installed crates even when OSV treats them as aliases.
  if (ecosystem !== "crates.io") name = canonicalName(name, ecosystem);
  return ecosystem + ":" + name;
}

export function releaseKey(pin: PackagePin) {
  const version =
    pin.ecosystem === "npm" ? pin.version.replace(/^v/u, "") : pin.version;
  return JSON.stringify([packageKey(pin), version]);
}

type PackageName = { name: string; ecosystem?: string };

export function matchesPackage(
  expected: PackageName,
  observed: PackageName,
): boolean {
  const ecosystem = expected.ecosystem ?? observed.ecosystem;
  if (observed.ecosystem !== undefined && ecosystem !== observed.ecosystem)
    return false;
  return (
    canonicalName(expected.name, ecosystem) ===
    canonicalName(observed.name, ecosystem)
  );
}

// A frame without an ecosystem can match both an alias and an exact name
// in another registry. Group those candidates together to detect ambiguity.
export function unqualifiedPackageKey(
  packages: Iterable<{ ecosystem: string; name: string | null } | undefined>,
) {
  const known = new Map<string, Set<string>>();
  for (const ecosystem of nameSeparators.keys())
    known.set(ecosystem, new Set());
  for (const pkg of packages) {
    if (!pkg?.name) continue;
    const ecosystem = osvBaseEcosystem(pkg.ecosystem);
    known.get(ecosystem)?.add(canonicalName(pkg.name, ecosystem));
  }
  return (name: string) => {
    for (const [ecosystem, names] of known) {
      const key = canonicalName(name, ecosystem);
      if (names.has(key)) return key;
    }
    return name;
  };
}

export function parseDependencyPackage(subject: string): DependencyPackage {
  const parts = subject.trim().split(":");
  const [base = ""] = parts;
  // Ecosystems can include a distribution release (Debian:12). Maven names
  // have two parts, and Android identifiers and Git URLs can contain colons.
  const maven = base === "Maven" || parts.at(-3) === "Maven";
  let nameIndex = parts.length - 1;
  if (["npm", "Android", "GIT", "SwiftURL"].includes(base)) nameIndex = 1;
  else if (maven) nameIndex--;
  const name = parts.slice(nameIndex).join(":");
  if (
    nameIndex < 1 ||
    (nameIndex > 1 && !parts[1]?.trim()) ||
    parts[1]?.startsWith("//") ||
    !/^[A-Za-z][A-Za-z0-9.-]*(?: [A-Za-z0-9.-]+)*$/u.test(base) ||
    !name ||
    name.startsWith("/") ||
    /[\s\\]/u.test(name) ||
    (maven && !/^[^:]+:[^:]+$/u.test(name))
  ) {
    throw new CodexSecurityError(
      "Expected a CVE ID or ecosystem:package, for example npm:example-package or PyPI:example-package.",
    );
  }
  if (base === "npm" && !/^(?:@[^@/:]+\/)?[^@/:]+$/u.test(name)) {
    throw new CodexSecurityError(
      "Expected an unversioned npm package, for example npm:example-package or npm:@scope/example-package.",
    );
  }
  return { ecosystem: parts.slice(0, nameIndex).join(":"), name };
}

// OSV can append a repository URL to Maven and Packagist. Use the base
// ecosystem for comparison rules only. The full string identifies the repository.
export function osvBaseEcosystem(ecosystem: string) {
  const separator = ecosystem.indexOf(":");
  if (separator < 0) return ecosystem;
  const base = ecosystem.slice(0, separator);
  if (base !== "Maven" && base !== "Packagist") return ecosystem;
  const repository = ecosystem.slice(separator + 1);
  if (!/^https?:\/\/[^/]/i.test(repository) || /[\s\\?#]|\/$/u.test(repository))
    return ecosystem;
  const url = URL.parse(repository);
  return url?.host && !url.username && !url.password ? base : ecosystem;
}
