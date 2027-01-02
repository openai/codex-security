import { compareDotted } from "./numeric-version.js";

// Up to four numbers and an optional stability, such as v1.2 or 1.2.0-RC1.
const release =
  /^v?(\d{1,5}(?:\.\d+){0,3})(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d)*))?(?:\+\S+)?$/i;
// A patch follows its release. Magento ships security fixes as 2.4.6-p1.
// All allowed aliases share their full stability name's first letter.
const stabilities = ["alpha", "beta", "rc", "stable", "patch"];

export const isComposerRelease = (version: string) =>
  release.test(version.trim());

function parse(version: string) {
  const [, numeric, stability = "stable", serial = ""] =
    release.exec(version.trim()) ?? [];
  if (!numeric) return;
  const name = stability.toLowerCase();
  return {
    numeric,
    rank: stabilities.findIndex((label) => label[0] === name[0]),
    serial: name === "stable" ? "" : serial,
  };
}

export function compareComposerVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  return (
    compareDotted(a.numeric, b.numeric) ||
    a.rank - b.rank ||
    // beta precedes beta0.
    compareDotted(a.serial, b.serial, "")
  );
}
