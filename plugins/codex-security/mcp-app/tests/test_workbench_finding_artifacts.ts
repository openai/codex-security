import assert from "node:assert/strict";
import { hash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const { patchPreview, artifactPaths, scanLocalRegularFile } =
  (await importSource(
    "src/workbench/finding-artifacts.ts",
  )) as typeof import("../src/workbench/finding-artifacts.ts");
const temporary = testDirectories(test);
const linux = { skip: process.platform !== "linux" };

test(
  "patch previews respect scan permissions, digests, UTF-8 and line boundaries",
  linux,
  async () => {
    const parent = await temporary.create("patch-preview-");
    const dir = join(parent, "scan");
    mkdirSync(dir);
    const cases = [
      Buffer.from("--- a\n+++ b\n+added\r\n-deleted\n++extra"),
      Buffer.from(
        "x".repeat(65533) +
          "\ndiff --git a b\n+" +
          "x".repeat(2 ** 21) +
          "\n-end",
      ),
      Buffer.from(
        "--- a\n+++ b\n@@ -1 +1 @@\n--- count;\n+++ count;\ndiff --git c d\nrename from c\nrename to d",
      ),
      Buffer.from("x".repeat(15997) + "🧪"),
      Buffer.concat([
        Buffer.alloc(15998, 120),
        Buffer.from([0xed, 0xa0, 0x80]),
      ]),
      Buffer.from([0xef, 0xbb, 0xbf, 0xff, 0, 0xe2]),
    ].map((bytes, i) => {
      const path = i + ".patch";
      writeFileSync(join(dir, path), bytes);
      const digest = "sha256:" + hash("sha256", bytes);
      return { path, digest, preview: patchPreview(dir, path, digest) };
    });
    const suffix = "\n... patch preview truncated ...";
    const stats = (
      additions = 0,
      deletions = 0,
      fileCount = 0,
      previewTruncated = true,
    ) => ({ additions, deletions, fileCount, previewTruncated });
    assert.deepEqual(
      cases.map((c) => c.preview),
      [
        {
          patch: "--- a\n+++ b\n+added\r\n-deleted\n++extra",
          patchStats: stats(2, 1, 1, false),
        },
        { patch: "x".repeat(16000) + suffix, patchStats: stats(1, 1, 1) },
        {
          patch:
            "--- a\n+++ b\n@@ -1 +1 @@\n--- count;\n+++ count;\ndiff --git c d\nrename from c\nrename to d",
          patchStats: stats(1, 1, 2, false),
        },
        { patch: "x".repeat(15997) + suffix, patchStats: stats() },
        { patch: "x".repeat(15998) + suffix, patchStats: stats() },
        { patch: "\ufeff\ufffd\0\ufffd", patchStats: stats(0, 0, 0, false) },
      ],
    );
    symlinkSync(join(dir, "0.patch"), join(dir, "link"));
    symlinkSync(dir, join(dir, "alias"));
    for (const path of [
      "1.patch",
      "../0.patch",
      "link",
      "alias/0.patch",
      "missing",
    ]) {
      assert.deepEqual(patchPreview(dir, path, cases[0].digest), {
        patch: null,
        patchStats: null,
      });
    }
    assert.equal(
      patchPreview(join(dir, "alias"), "0.patch", cases[0].digest),
      undefined,
    );

    const { path, digest } = cases[0];
    assert.equal(scanLocalRegularFile(dir, path, true), true);
    chmodSync(parent, 0o770);
    assert.equal(scanLocalRegularFile(dir, path), true);
    assert.equal(scanLocalRegularFile(dir, path, true), false);
    assert.deepEqual(patchPreview(dir, path, digest), {
      patch: null,
      patchStats: null,
    });
  },
);

test(
  "writeups enumerate bounded proof-of-concept files breadth first without following links",
  linux,
  async () => {
    const dir = await temporary.create("writeup-");
    const reportPath = "findings/item/item.md";
    const details = { writeup: { reportPath } };
    const poc = join(dir, "findings/item/poc");
    mkdirSync(join(poc, "CON"), { recursive: true });
    writeFileSync(join(poc, "CON", "hidden"), "");
    writeFileSync(join(dir, reportPath), "report");
    writeFileSync(join(poc, "a"), "");
    writeFileSync(
      Buffer.concat([Buffer.from(poc + "/"), Buffer.from([0xff])]),
      "",
    );
    assert.deepEqual(artifactPaths(dir, details), [
      reportPath,
      "findings/item/poc/a",
    ]);

    unlinkSync(join(dir, reportPath));
    for (let i = 0; i < 80; i++)
      mkdirSync(join(poc, String(i).padStart(2, "0")));
    for (const file of ["00/z", "79/over-limit", "λ", "CON.txt"])
      writeFileSync(join(poc, file), "");
    symlinkSync(join(poc, "a"), join(dir, reportPath));
    symlinkSync(dir, join(poc, "outside"));
    symlinkSync(join(poc, "a"), join(poc, "link"));
    assert.deepEqual(
      artifactPaths(dir, details),
      ["a", "λ", "00/z"].map((p) => "findings/item/poc/" + p),
    );
    unlinkSync(join(dir, reportPath));
    writeFileSync(join(dir, reportPath), "report");
    for (let i = 0; i < 42; i++) writeFileSync(join(poc, "file" + i), "");
    assert.deepEqual(artifactPaths(dir, details), [
      reportPath,
      "findings/item/poc/a",
      ...Array.from({ length: 42 }, (_, i) => "findings/item/poc/file" + i)
        .sort()
        .slice(0, 38),
    ]);
    assert.deepEqual(
      artifactPaths(dir, {
        writeup: { reportPath: "findings/item/../item.md" },
      }),
      [],
    );
  },
);
