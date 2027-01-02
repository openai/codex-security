// Normalize validated decimal components without building arbitrarily large integers.
export const digits = (value = "") => value.replace(/^0+/u, "") || "0";

// Equal-length digits sort lexically. An absent serial ("") precedes zero.
export function compareDigits(a: string, b: string) {
  return Math.sign(a.length - b.length) || (a < b ? -1 : a > b ? 1 : 0);
}

// Missing release components count as zero, so 4.7 matches 4.7.0.0.
export function compareParts(a: string[], b: string[], missing = "0") {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = compareDigits(a[i] ?? missing, b[i] ?? missing);
    if (diff) return diff;
  }
  return 0;
}

// Parsers already checked the separators, including hyphens in Composer serials.
function parts(value: string) {
  return (value.match(/\d+/gu) ?? []).map(digits);
}

export function compareDotted(a: string, b: string, missing = "0") {
  return a === b ? 0 : compareParts(parts(a), parts(b), missing);
}
