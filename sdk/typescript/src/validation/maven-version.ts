import { comparePythonVersions } from "./python-version.js";

// Dotted numeric core with at most one qualifier, such as Final, jre8 or M1.
const release = /^(\d+(?:\.\d+)*)(?:([.-]?)([A-Za-z]+)(?:([.-]?)(\d+))?)?$/u;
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

function parse(version: string) {
  const parts = release.exec(version);
  if (!parts) return;
  const [, numeric, prefix, label, separator, digits] = parts;
  let qualifier = label?.toLowerCase() ?? "";
  // Maven orders -rc-1 like -rc1, but -rc.1 sorts after both.
  if (
    separator &&
    (prefix !== "-" || !/^(alpha|beta|milestone|rc|cr|sp)$/u.test(qualifier))
  )
    return;
  // Maven 3 switches integer types at ten digits. An all-zero component
  // can then sort above 1 even though its canonical value is 0.
  if (/(?:^|\D)0{10,}(?!\d)/u.test(version)) return;
  // Maven expands the single letters a, b and m only when a digit follows.
  if (qualifier.length > 1 || digits !== undefined)
    qualifier = aliases.get(qualifier) ?? qualifier;
  const serial = digits ?? "0";
  let rank = qualifiers.indexOf(qualifier);
  if (rank < 0) rank = qualifiers.length;
  // In Final1 the alias disappears, leaving a number. Maven sorts that
  // after all named qualifiers. A trailing zero disappears as well.
  if (!qualifier && /[1-9]/u.test(serial)) rank = qualifiers.length + 1;
  // A zero serial disappears, so 1.0-rc.0 is the same release as 1.0-rc.
  const dotted = separator === "." && /[1-9]/u.test(serial);
  return { numeric: numeric!, qualifier, serial, rank, dotted };
}

export function compareMavenVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  // Both ecosystems zero-pad dotted numeric release components.
  const numeric = comparePythonVersions(a.numeric, b.numeric);
  if (numeric !== 0) return numeric;
  if (a.rank !== b.rank) return a.rank - b.rank;
  if (a.qualifier !== b.qualifier) return a.qualifier < b.qualifier ? -1 : 1;
  // Maven sorts a dotted serial after every other serial of its qualifier.
  if (a.dotted !== b.dotted) return a.dotted ? 1 : -1;
  return comparePythonVersions(a.serial, b.serial);
}
