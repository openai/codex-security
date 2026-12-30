// Pub follows SemVer but also orders build suffixes, so 0.3.5 precedes 0.3.5+1.
const release =
  /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/u;

// Dart's pub_semver keeps labels outside the signed 64-bit range as text.
const maxInteger = 2n ** 63n - 1n;
const maxDigits = maxInteger.toString().length;

function integer(digits: string) {
  const significant = digits.replace(/^0+/u, "") || "0";
  if (significant.length > maxDigits) return digits;
  const value = BigInt(significant);
  return value <= maxInteger ? value : digits;
}

function labels(text: string | undefined) {
  return (text?.split(".") ?? []).map((label) =>
    /^\d+$/u.test(label) ? integer(label) : label,
  );
}

type Labels = ReturnType<typeof labels>;

function parse(version: string) {
  const parts = release.exec(version);
  if (!parts) return;
  const core = parts.slice(1, 4).map(integer);
  if (core.some((part) => typeof part !== "bigint")) return;
  return { core, prerelease: labels(parts[4]), build: labels(parts[5]) };
}

function compareLabels(a: Labels, b: Labels) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const x = a[i]!;
    const y = b[i]!;
    if (x === y) continue;
    // Numbers sort before text.
    if (typeof x !== typeof y) return typeof x === "bigint" ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return Math.sign(a.length - b.length);
}

export function comparePubVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  const order = compareLabels(a.core, b.core);
  if (order) return order;
  // A stable release sorts after its prereleases.
  if (a.prerelease.length && !b.prerelease.length) return -1;
  if (!a.prerelease.length && b.prerelease.length) return 1;
  return (
    compareLabels(a.prerelease, b.prerelease) || compareLabels(a.build, b.build)
  );
}
