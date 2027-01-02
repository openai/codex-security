import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { reviewCases } from "../shared/grade.mjs";
import { cases } from "./grade.mjs";

const [file, ...outputs] = process.argv.slice(2);
assert.ok(outputs.length, "Usage: node review.mjs <reviews.json> <output>...");
const reviews = new Map(Object.entries(JSON.parse(readFileSync(file))));

const rows = outputs.map((output) => {
  const manifest = JSON.parse(readFileSync(join(output, "scan-manifest.json")));
  const bytes = readFileSync(join(output, "findings.json"));
  const mode = manifest.scan.mode === "deep_repository" ? "deep" : "standard";
  const { scanId, digest, deferredCount, hits, ids } = reviewCases(
    mode,
    manifest,
    bytes,
    cases,
  );
  const review = reviews.get(scanId);
  assert.ok(review, `Missing review or repeated scan: ${scanId}`);
  reviews.delete(scanId);
  const row = { scanId, digest, mode, deferredCount };
  for (const key of Object.keys(cases)) {
    const manual = review[key];
    assert.ok(Array.isArray(manual), `Missing ${key} review for ${scanId}`);
    const selected = new Set(manual);
    assert.equal(
      selected.size,
      manual.length,
      `Duplicate finding in ${key} for ${scanId}`,
    );
    for (const id of manual)
      assert.ok(ids.has(id), `Unknown finding ${id} for ${scanId}`);
    const graded = new Set(hits?.[key]);
    row[key] = {
      manual,
      graderMisses: hits ? [...selected.difference(graded)] : null,
      graderOnly: hits ? [...graded.difference(selected)] : null,
    };
  }
  return row;
});
assert.equal(reviews.size, 0, "Missing outputs for reviewed scans");
console.log(JSON.stringify(rows, null, 2));
