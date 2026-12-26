/** Fractional digits beyond Date's precision, normalized for lexical comparison. */
export function submillisecondDigits(timestamp: string): string {
  return timestamp.match(/\.\d{3}(\d*[1-9])/u)?.[1] ?? "";
}

/** Compare timestamps without dropping their sub-millisecond digits. */
export function compareTimestamps(left: string, right: string): number {
  const timestamp = Date.parse(left) - Date.parse(right);
  if (timestamp !== 0) return timestamp;
  const leftFraction = submillisecondDigits(left);
  const rightFraction = submillisecondDigits(right);
  return leftFraction < rightFraction
    ? -1
    : leftFraction > rightFraction
      ? 1
      : 0;
}
