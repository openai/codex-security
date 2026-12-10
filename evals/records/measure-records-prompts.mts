// After building the SDK, run node evals/records/measure-records-prompts.mts.
// Count only trusted instructions and the assignment. This replay makes no model calls.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { deduplicateRecords } from "../../sdk/typescript/dist/index.js";

const require = createRequire(
  new URL("../../sdk/typescript/package.json", import.meta.url),
);
const tokenizer = require("js-tiktoken").getEncoding("o200k_base");
const example = new URL(
  "../../plugins/codex-security/examples/legacy-completed-scan/findings.json",
  import.meta.url,
);
const { findings } = JSON.parse(await readFile(example, "utf8"));
const rows: { stage: string; original: number; compact: number }[] = [];
const result = await deduplicateRecords(
  {
    version: 1,
    observations: ["A", "B"].map((title, index) => ({
      id: String(index),
      finding: { ...findings[0], title },
    })),
    candidateRelationships: [
      { observationId: "0", candidateObservationIds: ["1"] },
    ],
  },
  {
    reviewRunner: {
      async run({ stage, trustedInstructions, prompt }) {
        const boundary = prompt.indexOf('\n\n{"findings":');
        assert(boundary > 0);
        assert(trustedInstructions.endsWith(prompt.slice(0, boundary)));
        const trusted = tokenizer.encode(trustedInstructions).length;
        rows.push({
          stage,
          original: trusted + tokenizer.encode(prompt).length,
          compact:
            trusted + tokenizer.encode(prompt.slice(boundary + 2)).length,
        });
        if (stage === "screening") {
          return {
            decisions: {
              "pair-1": { decision: "SAME", rationale: "Verify pair." },
            },
          };
        }
        return {
          decision: "DISTINCT",
          rationale: "Different synthetic labels.",
        };
      },
    },
  },
);
assert.equal(result.status, "completed");
assert.deepEqual(
  rows.map(({ stage }) => stage),
  ["screening", "pair-review"],
);
console.table(rows);
