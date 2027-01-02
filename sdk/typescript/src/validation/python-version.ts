import { compareDigits, compareParts, digits } from "./numeric-version.js";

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
    epoch: digits(epoch),
    release: release!.split(".").map(digits),
    pre: pre?.toLowerCase(),
    serial: digits(serial),
    post: post === undefined ? undefined : digits(post),
    dev: dev === undefined ? undefined : digits(dev),
    local: local
      ?.toLowerCase()
      .split(/[-_.]/u)
      .map((part) => (/^\d+$/u.test(part) ? digits(part) : part))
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

function compare(a: Version, b: Version) {
  const diff =
    compareDigits(a.epoch, b.epoch) ||
    compareParts(a.release, b.release) ||
    Math.sign(phase(a) - phase(b)) ||
    compareDigits(a.serial, b.serial) ||
    compareDigits(a.post ?? "", b.post ?? "");
  if (diff || a.dev === b.dev) return diff;
  // A dev build precedes the corresponding release.
  if (!a.dev || !b.dev) return a.dev ? -1 : 1;
  return compareDigits(a.dev, b.dev);
}

// Equality of installed releases includes the local build label.
export function pythonVersionKey(version: string) {
  const v = parse(version);
  if (!v) return;
  while (v.release.at(-1) === "0") v.release.pop();
  const base = v.release.join(".");
  return [v.epoch, base, phase(v), v.serial, v.post, v.dev, v.local].join(":");
}

export function comparePythonVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  const publicOrder = compare(a, b);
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
    return nx ? compareDigits(x, y) : x < y ? -1 : 1;
  }
  return Math.sign(l.length - r.length);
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
        return compare(candidate, { ...bound, dev: "0" }) < 0;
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

export const isPythonVersion = (version: string) => !!parse(version);

function unrelatedSourceTag(name: string, candidate: Version) {
  if (name === "trunk" || name === "nightly-binary") return true;
  // Keep numbers out of package names and labels except for known forms
  // like py3-0.8.0 and v4.49.0-SigLIP-2. Keep -x wildcards ambiguous.
  const core = name
    .replace(/^(?:py[23]-|@?[a-z][a-z/_-]*[@-])/i, "")
    .replace(/(?:-(?!x$)[a-z]+(?:-\d+)?|\.fix\d+|\.svn\.r\d+)$/i, "");
  const tag = core !== name && parse(core);
  if (!tag || tag.local || tag.release.length < 2) return false;
  return compareParts(tag.release, candidate.release) !== 0;
}

export function pythonListMatches(
  version: string,
  listed: string[],
  publicRange: boolean,
) {
  const candidate = parse(version);
  if (!candidate) return;
  // Tags alone leave this unset. One unknown version prevents exclusion.
  let canExclude: boolean | undefined;
  for (const name of listed) {
    const bound = parse(name);
    if (bound) {
      if (matches(candidate, "==", bound)) return true;
      canExclude ??= true;
    } else if (!publicRange || !unrelatedSourceTag(name, candidate)) {
      canExclude = false;
    }
  }
  if (canExclude) return false;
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
