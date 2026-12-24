import { expect, test } from "bun:test";
import * as fc from "fast-check";
import { matchScanFindings } from "../src/scan-comparison.js";
import { jsonCodex } from "./support/codex.js";
import { propertyOptions } from "./support/property.js";

function occurrences(findingId: string, count: number) {
  return Array.from({ length: count }, (_, i) => ({
    findingId,
    occurrenceId: `${findingId}-${i}`,
  }));
}

function ids(findings: Array<{ occurrenceId: string }>) {
  return findings.map(({ occurrenceId }) => occurrenceId);
}

test("keeps transitive identity groups separate across repeated occurrences", async () => {
  const count = fc.integer({ min: 0, max: 4 });
  const counts = fc.array(fc.tuple(count, count), {
    minLength: 1,
    maxLength: 20,
  });
  const codex = jsonCodex(() => ({ matches: [], uncertain: [] }));
  await fc.assert(
    fc.asyncProperty(counts, async (counts) => {
      const groups = counts.map(([before, after], i) => ({
        before: occurrences(`old-${i}`, before),
        after: occurrences(`new-${i}`, after),
        aliases: [
          [`old-${i}`, `historical-${i}`],
          [`historical-${i}`, `new-${i}`],
        ],
      }));
      const expected = groups
        .filter(({ before, after }) => before.length && after.length)
        .map(({ before, after }) => [ids(before), ids(after)])
        .sort();
      const before = groups.flatMap((group) => group.before);
      const after = groups.flatMap((group) => group.after);
      const knownFindingGroups = groups.flatMap((group) => group.aliases);

      for (const input of [
        { before, after, knownFindingGroups },
        {
          before: [...before].reverse(),
          after: [...after].reverse(),
          knownFindingGroups: [...knownFindingGroups].reverse(),
        },
      ]) {
        const { matches, uncertain } = await matchScanFindings(input, {
          codex,
        });
        expect(
          matches
            .map(({ beforeOccurrenceIds, afterOccurrenceIds }) => [
              [...beforeOccurrenceIds].sort(),
              [...afterOccurrenceIds].sort(),
            ])
            .sort(),
        ).toEqual(expected);
        expect(uncertain).toEqual([]);
      }
    }),
    propertyOptions,
  );
});
