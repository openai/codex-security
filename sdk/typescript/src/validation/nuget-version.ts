import semverCompare from "semver/functions/compare.js";
import semverValid from "semver/functions/valid.js";
import { comparePythonVersions } from "./python-version.js";

// One to four numbers, then SemVer prerelease labels and build metadata.
const release = /^(\d+(?:\.\d+){0,3})(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/u;

function parse(version: string) {
  const [, numeric, labels = ""] = release.exec(version.trim()) ?? [];
  // NuGet ignores the case of prerelease labels.
  const prerelease = `0.0.0${labels.toLowerCase()}`;
  if (numeric && semverValid(prerelease)) return { numeric, prerelease };
}

export function compareNugetVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  // 4.7 and 4.7.0.0 are the same release, as in PEP 440.
  return (
    comparePythonVersions(a.numeric, b.numeric) ||
    semverCompare(a.prerelease, b.prerelease)
  );
}
