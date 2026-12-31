import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gradeStudy } from "./grade.mjs";

const [file, ...outputs] = process.argv.slice(2);
assert.ok(outputs.length, "Usage: node review.mjs <reviews.json> <output>...");
const reviews = new Map(Object.entries(JSON.parse(readFileSync(file))));

const rows = outputs.map((output) => {
  const manifest = JSON.parse(readFileSync(join(output, "scan-manifest.json")));
  const bytes = readFileSync(join(output, "findings.json"));
  const mode = manifest.scan.mode === "deep_repository" ? "deep" : "standard";
  // Hits are independent of the fixture assignment. Ignore provisionalPass.
  const {
    scanId,
    digest,
    deferredCount = 0,
    hits,
  } = gradeStudy(mode, false, manifest, bytes);
  const review = reviews.get(scanId);
  assert.ok(review, `Missing review or repeated scan: ${scanId}`);
  reviews.delete(scanId);
  const { findings } = JSON.parse(bytes);
  const ids = new Set(findings.map((f) => f.findingId));
  const row = { scanId, digest, mode, deferredCount };
  for (const key of ["coverage", "missing"]) {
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
    row[key] = {
      manual,
      graderMisses: hits
        ? manual.filter((id) => !hits[key].includes(id))
        : null,
      graderOnly: hits ? hits[key].filter((id) => !selected.has(id)) : null,
    };
  }
  return row;
});
assert.equal(reviews.size, 0, "Missing outputs for reviewed scans");
console.log(JSON.stringify(rows, null, 2));
