export type TimestampParts = { milliseconds: number; fraction: string };

export function timestampParts(timestamp: string): TimestampParts {
  // Date.parse can misread long fractions. Parse only milliseconds and keep
  // the remaining digits through the last nonzero for lexical comparison.
  let fraction = "";
  const normalized = timestamp.replace(
    /(:\d{2}\.\d{3})(\d*[1-9])?0*/u,
    (_, seconds: string, extra = "") => {
      fraction = extra;
      return seconds;
    },
  );
  return { milliseconds: Date.parse(normalized), fraction };
}

export function compareTimestampParts(a: TimestampParts, b: TimestampParts) {
  const delta = a.milliseconds - b.milliseconds;
  if (delta !== 0) return delta;
  return a.fraction < b.fraction ? -1 : a.fraction > b.fraction ? 1 : 0;
}

/** Compare timestamps without dropping their sub-millisecond digits. */
export function compareTimestamps(left: string, right: string): number {
  return compareTimestampParts(timestampParts(left), timestampParts(right));
}
