/** Compare the sub-millisecond tail exactly, or at the precision recorded by the left timestamp. */
export function compareTimestamps(
  left: string,
  right: string,
  precision: "exact" | "left" = "exact",
): number {
  const timestamp = Date.parse(left) - Date.parse(right);
  if (timestamp !== 0) return timestamp;
  const tail = /\.\d{3}(\d+)/u;
  const recorded = left.match(tail)?.[1] ?? "";
  const other = right.match(tail)?.[1] ?? "";
  const width =
    precision === "left"
      ? recorded.length
      : Math.max(recorded.length, other.length);
  const a = recorded.padEnd(width, "0");
  const b = other.slice(0, width).padEnd(width, "0");
  return a < b ? -1 : a > b ? 1 : 0;
}
