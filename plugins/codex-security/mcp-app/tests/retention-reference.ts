import assert from "node:assert/strict";

// Check worker output and provenance without rerunning the merge being tested.
export function assertRetained(
  [manifest, findings, coverage]: Record<string, any>[],
  labels: string[],
) {
  assert.deepEqual(
    findings.findings.map((row: { title: string }) => row.title),
    labels.map((label) => "Unsafe request output " + label),
  );
  assert.equal(coverage.mode, "deep_repository");
  assert.deepEqual(coverage.includePaths, ["."]);
  assert.deepEqual(coverage.excludePaths, []);
  const sources = Object.entries(manifest.scan.preservedSources);
  assert.ok(sources.length);
  for (const [name, digest] of sources) {
    assert.match(String(digest), /^[0-9a-f]{64}$/u, name);
    if (/^(?:source-order|checkpoint-heads)\//u.test(name))
      assert.ok(name.endsWith(digest + ".json"));
  }
}
