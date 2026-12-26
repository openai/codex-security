export function order(a: bigint | number, b: bigint | number) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// Missing release components count as zero, so 4.7 matches 4.7.0.0.
export function compareNumericParts(
  a: (bigint | number)[],
  b: (bigint | number)[],
  missing = 0,
): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = order(a[i] ?? missing, b[i] ?? missing);
    if (diff) return diff;
  }
  return 0;
}

// Convert the numeric cores only after both versions match their release grammar.
export function compareDotted(a: string, b: string) {
  return compareNumericParts(
    a.split(".").map(BigInt),
    b.split(".").map(BigInt),
  );
}
