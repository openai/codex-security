import { z } from "zod";
import { CodexSecurityError } from "../errors.js";

export const cveIdSchema = z.string().regex(/^CVE-\d{4}-\d{4,}$/u);

export function parseSubject(subject: string) {
  const id = subject.trim().toUpperCase();
  return cveIdSchema.safeParse(id).success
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

export const pythonNameSeparator = /[-_.]+/gu;

// PEP 503 normalizes distribution names, not import paths or evidence.
export function pythonName(name: string) {
  return name.replace(pythonNameSeparator, "-").toLowerCase();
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
  return (expected.ecosystem ?? observed.ecosystem) === "PyPI"
    ? pythonName(expected.name) === pythonName(observed.name)
    : expected.name === observed.name;
}

// A frame without an ecosystem can match a PyPI spelling and an exact name
// in another ecosystem. Group those candidates together to detect ambiguity.
export function unqualifiedPackageKey(
  packages: Iterable<{ ecosystem: string; name: string | null } | undefined>,
) {
  const pythonKeys = new Set<string>();
  for (const pkg of packages) {
    if (pkg?.ecosystem === "PyPI" && pkg.name)
      pythonKeys.add(pythonName(pkg.name));
  }
  return (name: string) => {
    const key = pythonName(name);
    return pythonKeys.has(key) ? key : name;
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
