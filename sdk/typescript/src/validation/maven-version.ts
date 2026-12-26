import { comparePythonVersions } from "./python-version.js";

// At most one qualifier after the dotted numeric core, such as Final, jre8 or M1.
// A number attached to the qualifier can continue with dotted numbers, as in
// Liferay's quarterly releases 2024.Q1.13.
const suffix = /^(?:([.-]?)([A-Za-z]+)(?:([.-]?)(\d+)((?:\.\d+)*))?)?$/u;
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
  const [, prefix, label, separator, digits, rest = ""] = parts;
  let qualifier = label?.toLowerCase() ?? "";
  if (rest && separator) return;
  if (
    separator &&
    (prefix !== "-" || !/^(alpha|beta|milestone|rc|cr|sp)$/u.test(qualifier))
  )
    return;
  // Maven expands the single letters a, b and m only when a digit follows.
  if (qualifier.length > 1 || digits !== undefined)
    qualifier = aliases.get(qualifier) ?? qualifier;
  // Final1.2 stays unsupported. The alias disappears and leaves the numbers.
  if (rest && !qualifier) return;
  const serial = BigInt(digits ?? 0);
  let rank = qualifiers.indexOf(qualifier);
  if (rank < 0) rank = qualifiers.length;
  // In Final1 the alias disappears, leaving a number. Maven sorts that
  // after all named qualifiers. A trailing zero disappears as well.
  if (!qualifier && serial !== 0n) rank = qualifiers.length + 1;
  // A zero serial disappears, so 1.0-rc.0 is the same release as 1.0-rc.
  const dotted = separator === "." && serial !== 0n;
  return { qualifier, serial, rank, dotted, serials: `${serial}${rest}` };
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
  if (a.rank !== b.rank) return a.rank - b.rank;
  if (a.qualifier !== b.qualifier) return a.qualifier < b.qualifier ? -1 : 1;
  // Maven orders -rc-9 like -rc9, but -rc.1 sorts after both.
  if (a.dotted !== b.dotted) return a.dotted ? 1 : -1;
  // Zero-padded like the numeric core, so Q1.0 is Q1 and Q3 precedes Q3.5.
  return comparePythonVersions(a.serials, b.serials);
}
