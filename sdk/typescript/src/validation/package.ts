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

// Registries that treat several spellings of a name as one package. An advisory
// can use a spelling other than the published one.
const nameSeparators = new Map([
  // PEP 503 normalizes distribution names, not import paths or evidence.
  ["PyPI", /[-_.]+/gu],
  ["crates.io", /[-_]/gu],
]);

export function nameSeparator(ecosystem: string | undefined) {
  return nameSeparators.get(ecosystem ?? "");
}

export function canonicalName(name: string, ecosystem: string | undefined) {
  const separator = nameSeparator(ecosystem);
  return separator ? name.replace(separator, "-").toLowerCase() : name;
}

export function pythonName(name: string) {
  return canonicalName(name, "PyPI");
}

type PackageName = { name: string; ecosystem?: string };

export function matchesPackage(
  expected: PackageName,
  observed: PackageName,
): boolean {
  if (
    expected.ecosystem !== undefined &&
    observed.ecosystem !== undefined &&
    expected.ecosystem !== observed.ecosystem
  )
    return false;
  const ecosystem = expected.ecosystem ?? observed.ecosystem;
  return (
    canonicalName(expected.name, ecosystem) ===
    canonicalName(observed.name, ecosystem)
  );
}

// A frame without an ecosystem can match another spelling on PyPI or crates.io
// and an exact name in another ecosystem. Group those candidates together to
// detect ambiguity.
export function unqualifiedPackageKey(
  packages: Iterable<{ ecosystem: string; name: string | null } | undefined>,
) {
  const known = new Set<string>();
  for (const pkg of packages) {
    if (pkg?.name)
      known.add(pkg.ecosystem + ":" + canonicalName(pkg.name, pkg.ecosystem));
  }
  return (name: string) => {
    for (const ecosystem of nameSeparators.keys()) {
      const key = canonicalName(name, ecosystem);
      if (known.has(ecosystem + ":" + key)) return key;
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
