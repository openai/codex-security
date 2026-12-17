import assert from "node:assert/strict";
import { test } from "node:test";
import { createTraceCache } from "../src/dependency-trace/cache.ts";
import type { ScopeResult } from "../src/dependency-trace/types.ts";

function result(name: string): ScopeResult {
  return {
    complete: true,
    next: [],
    evidence: [
      {
        source: "file.ts",
        line: 3,
        step: {
          from: { kind: "file", name: "file.ts" },
          relation: "candidate_call",
          calleeText: name,
        },
      },
    ],
  };
}

test("reads and replacement refresh the recency of a complete scope", () => {
  const cache = createTraceCache(6800);
  const large = result("x".repeat(1000));
  const changed = result("y".repeat(1000));
  cache.store("a", large);
  cache.store("b", large);
  assert.deepEqual(cache.read("a"), large);
  cache.store("c", large);
  assert.equal(cache.read("b"), undefined);

  cache.store("a", changed);
  cache.store("d", large);
  assert.equal(cache.read("c"), undefined);
  assert.deepEqual(cache.read("a"), changed);
  assert.deepEqual(cache.read("d"), large);
  const other = createTraceCache();
  assert.equal(other.read("a"), undefined);
  other.store("a", large);
  cache.clear();
  assert.deepEqual(other.read("a"), large);
  assert.equal(cache.read("d"), undefined);
  cache.store("1", large);
  cache.store("2", large);
  assert.deepEqual(cache.read("1"), large);
});

test("only complete leaf evidence that fits can displace other entries", () => {
  const cache = createTraceCache(4096);
  const small = { ...result("observation"), omissions: [] };
  cache.store("a", small);
  const huge = "x".repeat(8192);
  for (const entry of [
    result(huge),
    { ...small, textMatches: [{ source: "registry.ts", text: huge }] },
    { ...small, next: [{ kind: "file", package: "pkg", path: huge }] },
    {
      ...small,
      next: [{ kind: "source_batch", package: "pkg", files: [huge] }],
    },
    { ...small, next: [{ kind: "file", package: "pkg", path: "src/a.ts" }] },
    { ...small, omissions: [{ path: "test", excludedBy: "scope" }] },
    { ...small, complete: false },
  ] satisfies ScopeResult[]) {
    cache.store("b", entry);
    assert.equal(cache.read("b"), undefined);
  }
  cache.store(huge, small);
  assert.equal(cache.read(huge), undefined);
  assert.deepEqual(cache.read("a"), small);
});

test("small entries also obey the entry-count limit", () => {
  const cache = createTraceCache();
  const value = result("observed");
  for (let i = 0; i < 1024; i++) cache.store(String(i), value);
  assert.deepEqual(cache.read("0"), value);
  cache.store("new", value);
  assert.equal(cache.read("1"), undefined);
  assert.deepEqual(cache.read("0"), value);
});
