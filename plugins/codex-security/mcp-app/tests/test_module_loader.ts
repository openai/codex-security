import assert from "node:assert/strict";
import { cp, mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

test("loads the coordinator fixture from a checkout path containing spaces", async (t) => {
  const checkout = await mkdtemp(path.join(tmpdir(), "test module paths "));
  t.after(() => rm(checkout, { recursive: true, force: true }));
  const tests = path.join(checkout, "tests");
  await mkdir(tests);
  const fixture = "deep_scan_coordinator_fixture.ts";
  for (const entry of [fixture, "import-module.ts", "support"]) {
    await cp(path.join(import.meta.dirname, entry), path.join(tests, entry), {
      recursive: true,
    });
  }
  for (const entry of ["src", "node_modules"]) {
    await symlink(
      path.resolve(import.meta.dirname, "..", entry),
      path.join(checkout, entry),
      "junction",
    );
  }
  const { DeepScanCoordinator } = await import(
    pathToFileURL(path.join(tests, fixture)).href
  );
  assert.equal(typeof DeepScanCoordinator, "function");
});
