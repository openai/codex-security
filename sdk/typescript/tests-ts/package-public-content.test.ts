import { readFileSync } from "node:fs";
import { brotliCompressSync } from "node:zlib";
import { describe, expect, test } from "bun:test";

import { assertPublicPackageContents } from "../scripts/package-public-content.mjs";

import { cleanCompressedPayload } from "./package-tar-fixtures.js";

function splitAsset(bytes: Buffer): Map<string, Buffer> {
  const middle = Math.floor(bytes.length / 2);
  return new Map([
    ["package/runtime.mjs.br.part-001", bytes.subarray(middle)],
    ["package/runtime.mjs.br.part-000", bytes.subarray(0, middle)],
  ]);
}

describe("npm package public contents", () => {
  test("reassembles out-of-order Brotli parts before checking their expanded contents", () => {
    expect(cleanCompressedPayload.toString("utf8")).toContain(" Go/w");
    assertPublicPackageContents(splitAsset(cleanCompressedPayload));
    const marker = brotliCompressSync(Buffer.from("go/synthetic-reference"));
    expect(() => assertPublicPackageContents(splitAsset(marker))).toThrow(
      "internal reference",
    );
    const trailing = Buffer.concat([
      cleanCompressedPayload,
      Buffer.from("extra"),
    ]);
    expect(() => assertPublicPackageContents(splitAsset(trailing))).toThrow(
      "trailing Brotli data",
    );
  });

  test("checks the approved PNG digest before exempting binary contents", () => {
    const approved = readFileSync(
      new URL(
        "../../../plugins/codex-security/assets/logo.png",
        import.meta.url,
      ),
    );
    expect(() =>
      assertPublicPackageContents(new Map([["package/logo.png", approved]])),
    ).not.toThrow();
    const changed = Buffer.from(approved);
    const last = changed.length - 1;
    changed.writeUInt8(changed.readUInt8(last) ^ 1, last);
    expect(() =>
      assertPublicPackageContents(new Map([["package/logo.png", changed]])),
    ).toThrow("npm tarball contains an unexpected PNG asset");
  });

  test("keeps the expanded Brotli size bound", () => {
    const bytes = brotliCompressSync(Buffer.alloc(32 * 1024 * 1024 + 1));
    expect(() =>
      assertPublicPackageContents(new Map([["package/runtime.mjs.br", bytes]])),
    ).toThrow();
  });

  test("checks plaintext and public paths", () => {
    expect(() =>
      assertPublicPackageContents(
        new Map([["package/README.md", Buffer.from("Public documentation.")]]),
      ),
    ).not.toThrow();
    expect(() =>
      assertPublicPackageContents(
        new Map([
          ["package/README.md", Buffer.from("See go/synthetic-reference.")],
        ]),
      ),
    ).toThrow("npm tarball contains an internal reference.");
    expect(() =>
      assertPublicPackageContents(
        new Map([
          ["package/go/synthetic-reference.br", cleanCompressedPayload],
        ]),
      ),
    ).toThrow("npm tarball contains an internal reference.");
  });
});
