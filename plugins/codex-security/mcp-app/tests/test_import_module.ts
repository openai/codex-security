import assert from "node:assert/strict";
import { test } from "node:test";
import { importModule } from "./import-module.ts";

test("bundled errors preserve diagnostics and use file locations in stacks", async () => {
  const { fail } = await importModule({
    stdin: {
      contents:
        'export function fail() { throw new Error("synthetic token=example"); }',
    },
  });
  assert.throws(fail, (error: Error) => {
    assert.equal(error.message, "synthetic token=example");
    assert.match(error.stack!, /file:\/\/.*\.mjs:\d+:\d+/);
    assert.doesNotMatch(error.stack!, /data:text\/javascript/);
    return true;
  });
});

test("concurrent builds share module identity only when their output matches", async () => {
  const build = (value: number) =>
    importModule({
      stdin: { contents: "export const value = FIXTURE_VALUE;" },
      define: { FIXTURE_VALUE: String(value) },
    });
  const [first, same, other] = await Promise.all([
    build(1),
    build(1),
    build(2),
  ]);
  assert.equal(first, same);
  assert.equal(first.value, 1);
  assert.equal(other.value, 2);
});
