import { comparePythonVersions } from "./python-version.js";

// Maven orders well-known qualifiers first, then other names alphabetically.
const qualifiers = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const aliases = new Map([
  ["a", "alpha"],
  ["b", "beta"],
  ["m", "milestone"],
  ["cr", "rc"],
]);

// Support dotted numeric releases with at most one numbered qualifier.
const release = /^([0-9]+(?:\.[0-9]+)*)(?:[.-]([A-Za-z]+)([0-9]+))?$/u;
function parse(version: string) {
  const parts = release.exec(version);
  if (!parts) return;
  const name = parts[2]?.toLowerCase() ?? "";
  // Maven treats the number after a release alias as a nested numeric item.
  if (["ga", "final", "release"].includes(name)) return;
  return {
    numeric: parts[1]!,
    qualifier: aliases.get(name) ?? name,
    serial: parts[3] ?? "0",
  };
}

export function compareMavenVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  // Both ecosystems zero-pad dotted numeric components.
  const numeric = comparePythonVersions(a.numeric, b.numeric);
  if (numeric !== 0) return numeric;
  if (a.qualifier === b.qualifier)
    return comparePythonVersions(a.serial, b.serial);
  const i = qualifiers.indexOf(a.qualifier);
  const j = qualifiers.indexOf(b.qualifier);
  if (i === j) return a.qualifier < b.qualifier ? -1 : 1;
  if (i === -1) return 1;
  if (j === -1) return -1;
  return i - j;
}
