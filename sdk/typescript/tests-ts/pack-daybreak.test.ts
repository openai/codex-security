import { expect, test } from "bun:test";
import { gzipSync } from "node:zlib";
import { verifyDaybreak } from "../scripts/pack-daybreak.mjs";
import { archive, paxExtension, tarRecord } from "./package-tar-fixtures.js";

test("a repack must preserve payloads and executable modes, including long paths", () => {
  const path = "package/_bundled_plugin/" + "nested/".repeat(15) + "launcher";
  const files = new Map([[path, Buffer.from("original")]]);
  const modes = new Map([[path, 0o755]]);
  const check = (contents: string, mode: number) =>
    verifyDaybreak(
      gzipSync(
        archive(
          paxExtension({ path }),
          tarRecord(Buffer.from(contents), {
            name: "package/placeholder",
            mode,
          }),
        ),
      ),
      files,
      modes,
    );
  check("original", 0o755);
  expect(() => check("original", 0o644)).toThrow("paths or modes");
  expect(() => check("modified", 0o755)).toThrow("payload");
});

test("checks public content even when the new README matches the staged copy", () => {
  const name = "package/README.md";
  const bytes = Buffer.from("go/synthetic-reference");
  const mode = 0o644;
  const packed = gzipSync(archive(tarRecord(bytes, { name, mode })));
  expect(() =>
    verifyDaybreak(packed, new Map([[name, bytes]]), new Map([[name, mode]])),
  ).toThrow("internal reference");
});
