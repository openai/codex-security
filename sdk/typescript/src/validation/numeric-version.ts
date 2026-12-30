export function order(a: bigint | number, b: bigint | number) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// Missing release components count as zero, so 4.7 matches 4.7.0.0.
export function compareNumericParts(
  a: readonly (bigint | number)[],
  b: readonly (bigint | number)[],
  missing = 0,
): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = order(a[i] ?? missing, b[i] ?? missing);
    if (diff) return diff;
  }
  return 0;
}

export const numericParts = (core: string) => core.split(".").map(BigInt);

// Qualifiers often differ on otherwise identical, already validated cores.
export function compareDotted(a: string, b: string) {
  return a === b ? 0 : compareNumericParts(numericParts(a), numericParts(b));
}
