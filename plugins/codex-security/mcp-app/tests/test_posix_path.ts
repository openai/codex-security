import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const { decodePosixBytes, encodePosixPath } = await importSource(
  "src/helpers/posix-path.ts",
);

test("a preview cut inside a UTF-8 character preserves every trailing byte", () => {
  const prefix = "文".repeat(21844);
  for (const size of [1, 2, 3]) {
    const tail = Buffer.from("😀").subarray(0, size);
    const data = Buffer.concat([Buffer.from(prefix), tail]);
    const decoded = decodePosixBytes(data);
    assert.equal(decoded, prefix + "\udcf0\udc9f\udc98".slice(0, size));
    assert.deepEqual(encodePosixPath(decoded), data);
  }
});

test("invalid bytes before valid text still round-trip", () => {
  for (const text of ["ab", "文", "😀"]) {
    const data = Buffer.concat([
      Buffer.from("a"),
      Buffer.from([255]),
      Buffer.from(text),
    ]);
    const decoded = decodePosixBytes(data);
    assert.equal(decoded, "a\udcff" + text);
    assert.deepEqual(encodePosixPath(decoded), data);
  }
});
