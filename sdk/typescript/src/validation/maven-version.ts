import { comparePythonVersions } from "./python-version.js";

// At most one qualifier after the dotted numeric core, such as Final, jre8 or M1,
// then at most one build number, as in 4.7.0-3 or 7.2.10.fp1-1.
const suffix = /^(?:([.-]?)([A-Za-z]+)(?:([.-]?)(\d+))?)?(?:-(\d+))?$/u;
// Stop only at a qualifier or the end. Empty dotted components and non-ASCII
// digits can extend Maven's numeric core beyond what we can parse.
const leadingNumbers = /^\d+(?:\.\d+)*(?=$|-|\.?[A-Za-z])/u;
const qualifiers = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const aliases = new Map([
  ["a", "alpha"],
  ["b", "beta"],
  ["m", "milestone"],
  ["cr", "rc"],
  ["ga", ""],
  ["final", ""],
  ["release", ""],
]);

function parseQualifier(text: string) {
  const parts = suffix.exec(text);
  if (!parts) return;
  const [, prefix, label, separator, digits, buildDigits] = parts;
  let qualifier = label?.toLowerCase() ?? "";
  if (
    separator &&
    (prefix !== "-" || !/^(alpha|beta|milestone|rc|cr|sp)$/u.test(qualifier))
  )
    return;
  // Maven expands the single letters a, b and m only when a digit follows.
  if (qualifier.length > 1 || digits !== undefined)
    qualifier = aliases.get(qualifier) ?? qualifier;
  const serial = BigInt(digits ?? 0);
  const build = BigInt(buildDigits ?? 0);
  // Final1-1 and rc.0-1 stay unsupported. Maven drops the alias or the zero,
  // and the build number then sorts differently.
  if (label && buildDigits && (!qualifier || (separator === "." && !serial)))
    return;
  let rank = qualifiers.indexOf(qualifier);
  if (rank < 0) rank = qualifiers.length;
  // In Final1 the alias disappears, leaving a number. Maven sorts that
  // after all named qualifiers. A trailing zero disappears as well.
  if (!qualifier && serial !== 0n) rank = qualifiers.length + 1;
  // Keep numeric builds separate from numbered release aliases. Published
  // ranges can place 7.4.2-1 before 7.4.2-ga3 despite Maven's ordering.
  if (!label && build !== 0n) rank = qualifiers.length + 2;
  // A zero serial disappears, so 1.0-rc.0 is the same release as 1.0-rc.
  const dotted = separator === "." && serial !== 0n;
  return { qualifier, serial, build, rank, dotted };
}

function numbers(version: string) {
  // Maven 3 switches integer types at ten digits. An all-zero component
  // can then sort above 1 even though its canonical value is 0.
  if (/(?:^|\D)0{10,}(?!\d)/u.test(version)) return;
  return leadingNumbers.exec(version)?.[0];
}

export function mavenVersionParts(version: string) {
  const numeric = numbers(version);
  if (numeric)
    return {
      numeric,
      qualifier: parseQualifier(version.slice(numeric.length)),
    };
}

export function compareMavenVersions(left: string, right: string) {
  const x = numbers(left);
  const y = numbers(right);
  if (!x || !y) return;
  // Both ecosystems zero-pad dotted numeric release components. A different
  // number settles the order before Maven reads the rest of either version,
  // as in the Jenkins releases 1183.v774b_0b_0a_a_451 and 1184.v85d16b_d851b_3.
  const numeric = comparePythonVersions(x, y);
  if (numeric !== 0 || left === right) return numeric;
  const a = parseQualifier(left.slice(x.length));
  const b = parseQualifier(right.slice(y.length));
  if (!a || !b) return;
  if (a.rank !== b.rank) {
    if (Math.min(a.rank, b.rank) > qualifiers.length) return;
    return a.rank - b.rank;
  }
  if (a.qualifier !== b.qualifier) return a.qualifier < b.qualifier ? -1 : 1;
  // Maven orders -rc-9 like -rc9, but -rc.1 sorts after both.
  if (a.dotted !== b.dotted) return a.dotted ? 1 : -1;
  if (a.serial !== b.serial) return a.serial < b.serial ? -1 : 1;
  return a.build < b.build ? -1 : a.build > b.build ? 1 : 0;
}
