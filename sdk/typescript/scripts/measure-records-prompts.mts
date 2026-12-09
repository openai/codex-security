// Offline replay. Keep the host contract unchanged until a blinded model
// comparison can measure false merges, missed duplicates and billed usage.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Tiktoken } from "js-tiktoken/lite";
import o200k from "js-tiktoken/ranks/o200k_base";
import { deduplicateRecords } from "../src/deduplication/records.js";
import type { FindingsDocument, Finding } from "../src/models.js";

const example: FindingsDocument = JSON.parse(
  await readFile(
    new URL(
      "../_bundled_plugin/examples/legacy-completed-scan/findings.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const titles = ["A", "A", "B", "C", "D", "D"];
const observations = titles.map((title, index) => ({
  id: String(index),
  finding: { ...example.findings[0]!, title },
}));
const tokenizer = new Tiktoken(o200k);
const rows: { stage: string; original: number; compact: number }[] = [];
const result = await deduplicateRecords(
  {
    version: 1,
    observations,
    candidateRelationships: ["0", "2", "4"].map((observationId, index) => ({
      observationId,
      candidateObservationIds: [String(index * 2 + 1)],
    })),
  },
  {
    reviewRunner: {
      async run({ stage, trustedInstructions, prompt }) {
        const boundary = prompt.indexOf('\n\n{"findings":');
        assert(boundary > 0);
        // Only remove the assignment preamble if all of it is already trusted.
        assert(trustedInstructions.endsWith(prompt.slice(0, boundary)));
        const records = prompt.slice(boundary + 2);
        const trustedTokens = tokenizer.encode(trustedInstructions).length;
        const measure = (assignment: string) =>
          trustedTokens + tokenizer.encode(assignment).length;
        rows.push({
          stage,
          original: measure(prompt),
          compact: measure(records),
        });
        const { findings }: { findings: [Finding, Finding] } =
          JSON.parse(records);
        const [a, b] = findings;
        // Nominate every pair so the second stage sees both outcomes.
        if (stage === "screening")
          return {
            decisions: {
              "pair-1": { decision: "SAME", rationale: "Verify pair." },
            },
          };
        if (a.title !== b.title)
          return {
            decision: "DISTINCT",
            rationale: "Different synthetic labels.",
          };
        return {
          decision: "SAME",
          rationale: "Matching synthetic labels.",
          canonicalFindingId: a.findingId,
          mergedFinding: a,
        };
      },
    },
  },
);
assert.equal(result.status, "completed", JSON.stringify(result.unresolved));
assert.deepEqual(
  result.groups.map((group) => group.observationIds.toSorted()).sort(),
  [["0", "1"], ["2"], ["4", "5"]],
);
assert.equal(rows.length, 6);
console.table([
  ...rows,
  {
    stage: "total",
    original: rows.reduce((sum, row) => sum + row.original, 0),
    compact: rows.reduce((sum, row) => sum + row.compact, 0),
  },
]);
