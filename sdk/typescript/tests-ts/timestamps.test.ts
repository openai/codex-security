import { expect, test } from "bun:test";
import { compareTimestamps } from "../src/timestamps.js";

test.each(["000010", "012"])(
  "trailing zeros preserve the instant .%s",
  (digits) => {
    expect(
      compareTimestamps(
        `2026-07-01T00:00:00.${digits}Z`,
        `2026-07-01T05:30:00.${digits}000000+05:30`,
      ),
    ).toBe(0);
  },
);

test.each([
  [
    "offsets and fractional seconds",
    "2026-08-01T03:00:00+02:00",
    "2026-08-01T01:00:00.100000Z",
  ],
  [
    "millisecond boundaries",
    "2026-08-01T01:00:00.481998Z",
    "2026-08-01T01:00:00.482012Z",
  ],
  [
    "offset microseconds",
    "2026-08-01T03:00:00.000001+02:00",
    "2026-08-01T01:00:00.000002Z",
  ],
])("compares %s chronologically in both directions", (_, older, newer) => {
  expect(compareTimestamps(older, newer)).toBeLessThan(0);
  expect(compareTimestamps(newer, older)).toBeGreaterThan(0);
});
