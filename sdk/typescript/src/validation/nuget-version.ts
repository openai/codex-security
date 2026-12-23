// One to four numbers, then SemVer prerelease labels and build metadata.
const release =
  /^(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/u;

// NuGet's VersionComparer uses Int32.TryParse. Larger labels retain their
// spelling and sort with the other case-insensitive strings.
function labelValue(label: string) {
  if (/^-?\d+$/u.test(label)) {
    const n = Number(label);
    if (n >= -2147483648 && n <= 2147483647) return n;
  }
  return label;
}

function parse(version: string) {
  const [, core, labels, build] = release.exec(version.trim()) ?? [];
  if (!core) return;
  // NuGetVersion.TryParse uses System.Version components. Only numeric
  // prerelease labels reject leading zeros. Build metadata does not sort.
  const numeric = core.split(".").map(Number);
  if (
    numeric.some((part) => part > 2147483647) ||
    labels?.split(".").some((part) => !part || /^0\d+$/u.test(part)) ||
    build?.split(".").includes("")
  )
    return;
  return { numeric, prerelease: labels?.toLowerCase() };
}

function compareCore(a: number[], b: number[]) {
  // Missing components count as zero, so 4.7 matches 4.7.0.0.
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff) return Math.sign(diff);
  }
  return 0;
}

// NuGet compares release labels as strings for equality, even when two
// different labels (such as -0 and 0) have the same numeric order.
export function nugetVersionMatches(version: string, listed: string) {
  const a = parse(version);
  const b = parse(listed);
  if (!a || !b) return;
  return (
    a.prerelease === b.prerelease && compareCore(a.numeric, b.numeric) === 0
  );
}

export function compareNugetVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  const order = compareCore(a.numeric, b.numeric);
  if (order) return order;
  if (a.prerelease === b.prerelease) return 0;
  // A stable release sorts after every prerelease.
  if (!a.prerelease || !b.prerelease) return a.prerelease ? -1 : 1;
  const x = a.prerelease.split(".");
  const y = b.prerelease.split(".");
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const first = labelValue(x[i]!);
    const second = labelValue(y[i]!);
    if (first === second) continue;
    if (typeof first !== typeof second)
      return typeof first === "number" ? -1 : 1;
    return first < second ? -1 : 1;
  }
  return Math.sign(x.length - y.length);
}
