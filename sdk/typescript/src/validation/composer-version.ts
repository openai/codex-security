import { comparePythonVersions } from "./python-version.js";

// Up to four numbers and an optional stability, such as v1.2 or 1.2.0-RC1.
const release =
  /^v?(\d{1,5}(?:\.\d+){0,3})(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d)*))?(?:\+\S+)?$/i;
// A patch follows its release. Magento ships security fixes as 2.4.6-p1.
const stabilities = [
  ["alpha", "a"],
  ["beta", "b"],
  ["rc"],
  ["stable"],
  ["patch", "pl", "p"],
];

export const isComposerRelease = (version: string) =>
  release.test(version.trim());

function parse(version: string) {
  const [, numeric, stability = "stable", serial = ""] =
    release.exec(version.trim()) ?? [];
  if (!numeric) return;
  const name = stability.toLowerCase();
  return {
    numeric,
    rank: stabilities.findIndex((names) => names.includes(name)),
    serial: name === "stable" ? [] : (serial.match(/\d+/gu) ?? []).map(BigInt),
  };
}

export function compareComposerVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  const order = comparePythonVersions(a.numeric, b.numeric) || a.rank - b.rank;
  if (order) return order;
  for (let i = 0; i < Math.max(a.serial.length, b.serial.length); i++) {
    // beta precedes beta1.
    const x = a.serial[i] ?? -1n;
    const y = b.serial[i] ?? -1n;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}
