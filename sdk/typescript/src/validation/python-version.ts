// PEP 440 allows spelling variants such as 1.0-alpha1, 1.0a1 and v1.0a1.
const versionPattern = new RegExp(
  [
    /^v?(?:(?<epoch>\d+)!)?(?<release>\d+(?:\.\d+)*)/.source,
    /(?:[-_.]?(?<pre>alpha|a|beta|b|preview|pre|rc|c)[-_.]?(?<serial>\d*))?/
      .source,
    /(?:-(?<implicitPost>\d+)|[-_.]?(?:post|rev|r)[-_.]?(?<post>\d*))?/.source,
    /(?:[-_.]?dev[-_.]?(?<dev>\d*))?/.source,
    /(?:\+(?<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/.source,
  ].join(""),
  "i",
);

function parse(version: string) {
  const parts = versionPattern.exec(version.trim())?.groups;
  if (!parts) return;
  const {
    epoch,
    release,
    pre,
    serial,
    implicitPost,
    post = implicitPost,
    dev,
    local,
  } = parts;
  return {
    epoch: BigInt(epoch ?? 0),
    release: release!.split(".").map(BigInt),
    pre: pre?.toLowerCase(),
    serial: BigInt(serial ?? 0),
    post: post === undefined ? undefined : BigInt(post),
    dev: dev === undefined ? undefined : BigInt(dev),
    local: local
      ?.toLowerCase()
      .split(/[-_.]/u)
      .map((part) => (/^\d+$/u.test(part) ? BigInt(part).toString() : part))
      .join("."),
  };
}

type Version = NonNullable<ReturnType<typeof parse>>;

function phase({ pre, dev, post }: Version) {
  if (!pre && dev !== undefined && post === undefined) return 0;
  if (pre?.startsWith("a")) return 1;
  if (pre?.startsWith("b")) return 2;
  if (pre) return 3; // release candidate
  return 4; // final or post-release
}

function order(a: bigint | number, b: bigint | number) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// Both inputs are numeric cores already parsed by their ecosystem.
export function compareDotted(a: string, b: string) {
  return a === b
    ? 0
    : compareRelease(a.split(".").map(BigInt), b.split(".").map(BigInt));
}

// Missing release components count as zero, so 4.7 matches 4.7.0.0.
export function compareRelease(
  a: readonly (number | bigint)[],
  b: readonly (number | bigint)[],
  missing = 0n,
) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = order(a[i] ?? missing, b[i] ?? missing);
    if (diff) return diff;
  }
  return 0;
}

function compare(a: Version, b: Version) {
  // A post-release follows its base. A dev build precedes its release.
  return (
    order(a.epoch, b.epoch) ||
    compareRelease(a.release, b.release) ||
    phase(a) - phase(b) ||
    order(a.serial, b.serial) ||
    order(a.post ?? -1n, b.post ?? -1n) ||
    order(a.dev ?? Infinity, b.dev ?? Infinity)
  );
}

// Equality of installed releases includes the local build label.
export function pythonVersionKey(version: string) {
  const v = parse(version);
  if (!v) return;
  while (v.release.at(-1) === 0n) v.release.pop();
  const base = v.release.join(".");
  return [v.epoch, base, phase(v), v.serial, v.post, v.dev, v.local].join(":");
}

export function comparePythonVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  const publicOrder = Math.sign(compare(a, b));
  if (publicOrder || a.local === b.local) return publicOrder;
  // Local labels break ties after the public version. Numeric segments
  // sort after text and compare numerically.
  const l = a.local?.split(".") ?? [];
  const r = b.local?.split(".") ?? [];
  for (let i = 0; i < Math.min(l.length, r.length); i++) {
    const x = l[i]!;
    const y = r[i]!;
    if (x === y) continue;
    const nx = /^\d+$/u.test(x);
    const ny = /^\d+$/u.test(y);
    if (nx !== ny) return nx ? 1 : -1;
    return nx ? order(BigInt(x), BigInt(y)) : x < y ? -1 : 1;
  }
  return order(l.length, r.length);
}

// A dependency specifier keeps prereleases of a bound out of `<` and its
// post-releases out of `>`. An advisory range follows release order instead.
function matches(
  candidate: Version,
  operator: string,
  bound: Version,
  mode?: "advisory",
) {
  if (operator === "==" || operator === "!=") {
    // A public version matches every local build. An explicit label must match.
    const equal =
      compare(candidate, bound) === 0 &&
      (bound.local === undefined || candidate.local === bound.local);
    return operator === "==" ? equal : !equal;
  }
  if (bound.local !== undefined) return;
  if (mode === "advisory") {
    if (operator === "<") return compare(candidate, bound) < 0;
    if (operator === ">") return compare(candidate, bound) > 0;
  }
  switch (operator) {
    case "<=":
      return compare(candidate, bound) <= 0;
    case ">=":
      return compare(candidate, bound) >= 0;
    case "<":
      // <1.0 excludes 1.0rc1, and <1.0.post1 excludes 1.0.post1.dev1.
      if (bound.pre === undefined && bound.dev === undefined)
        return compare(candidate, { ...bound, dev: 0n }) < 0;
      return compare(candidate, bound) < 0;
    case ">":
      // >1.0 excludes post-releases of 1.0.
      if (candidate.post !== undefined && bound.post === undefined) {
        const base = { ...candidate, post: undefined, dev: undefined };
        if (compare(base, bound) === 0) return false;
      }
      return compare(candidate, bound) > 0;
  }
}

export const isPythonVersion = (version: string) =>
  versionPattern.test(version.trim());

function unrelatedSourceTag(name: string, candidate: Version) {
  if (name === "trunk" || name === "nightly-binary") return true;
  const core = name.replace(/^py[23]-|(?:-git|\.fix\d+|\.svn\.r\d+)$/u, "");
  if (core === name) return false;
  const tag = parse(core);
  return !!tag && compareRelease(tag.release, candidate.release) !== 0;
}

export function pythonListMatches(
  version: string,
  listed: string[],
  publicRange: boolean,
) {
  const candidate = parse(version);
  if (!candidate) return;
  let comparable = false;
  let unknown = false;
  for (const name of listed) {
    const bound = parse(name);
    if (bound) {
      if (matches(candidate, "==", bound)) return true;
      comparable = true;
    } else if (!publicRange || !unrelatedSourceTag(name, candidate)) {
      unknown = true;
    }
  }
  // Source tags alone can never rule out a match.
  if (comparable && !unknown) return false;
}

export function pythonRangeMatches(
  version: string,
  range: string,
  mode?: "advisory",
) {
  const candidate = parse(version);
  if (!candidate) return;
  let result: boolean | undefined = true;
  // Python dependency specifiers permit one trailing comma.
  for (const term of range.replace(/,\s*$/u, "").split(",")) {
    const match = /^\s*(<=|>=|==|!=|<|>)\s*(\S+)\s*$/u.exec(term);
    const bound = match && parse(match[2]!);
    const included = bound
      ? matches(candidate, match[1]!, bound, mode)
      : undefined;
    if (included === false) return false;
    if (included === undefined) result = undefined;
  }
  return result;
}
