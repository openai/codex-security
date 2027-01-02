import { isRecord } from "./record.js";
import { posix } from "node:path";

export interface FindingPathScope {
  includePaths: readonly string[] | ReadonlySet<string>;
  filePaths?: readonly string[];
  excludePaths?: readonly string[];
}

export type LocatedFinding = Record<string, unknown> & {
  locations: { path: string }[];
};

export function hasFindingLocations(value: unknown): value is LocatedFinding {
  return (
    isRecord(value) &&
    Array.isArray(value.locations) &&
    value.locations.every(
      (item) => isRecord(item) && typeof item.path === "string",
    )
  );
}

/** Match normalized paths against the frozen selection, independent of the live checkout. */
export function findingPathMatcher({
  includePaths,
  filePaths = [],
  excludePaths = [],
}: FindingPathScope) {
  const normalize = (scope: string) =>
    posix.normalize(scope).replace(/\/$/u, "");
  const exclusions = excludePaths.map(normalize);
  const diff = "has" in includePaths;
  const included = diff ? includePaths : new Set(includePaths.map(normalize));
  if (!diff && included.has(".") && !exclusions.length) return;
  const files = new Set(filePaths.map(normalize));
  // Every member of a diff inventory is an exact path, even for deleted files.
  const directories = diff
    ? []
    : [...included].filter((path) => !files.has(path));
  return (path: string) => {
    const within = (scope: string) =>
      scope === "." || path === scope || path.startsWith(`${scope}/`);
    return (
      (included.has(path) || directories.some(within)) &&
      !exclusions.some(within)
    );
  };
}
