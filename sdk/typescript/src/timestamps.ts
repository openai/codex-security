export function timestampParts(timestamp: string) {
  // Date.parse can misread long fractions with leading zeros. Give it only
  // the milliseconds and keep the rest for ordering equivalent clock ticks.
  let fraction = "";
  const normalized = timestamp.replace(
    /(:\d{2}\.\d{3})(\d+)/u,
    (_, seconds: string, extra: string) => {
      fraction = extra.replace(/(?<!0)0+$/u, "");
      return seconds;
    },
  );
  return { milliseconds: Date.parse(normalized), fraction };
}

/** Compare timestamps without dropping their sub-millisecond digits. */
export function compareTimestamps(left: string, right: string): number {
  const a = timestampParts(left);
  const b = timestampParts(right);
  const timestamp = a.milliseconds - b.milliseconds;
  if (timestamp !== 0) return timestamp;
  return a.fraction < b.fraction ? -1 : a.fraction > b.fraction ? 1 : 0;
}
