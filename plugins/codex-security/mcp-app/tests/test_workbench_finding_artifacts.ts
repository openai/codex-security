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
import { after, test } from "node:test";
import { importSource } from "./import-module.ts";
import { runWorkbenchPython } from "./support/python-migrations.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { patchPreview, artifactPaths, scanLocalRegularFile } =
  (await importSource(
    "src/workbench/finding-artifacts.ts",
  )) as typeof import("../src/workbench/finding-artifacts.ts");
const temporary = createTemporaryDirectories(true);
after(() => temporary.cleanup());
const linux = { skip: process.platform !== "linux" };

test(
  "patch previews match Python across digest, UTF-8 and line boundaries",
  linux,
  async () => {
    const dir = await temporary.create("patch-preview-");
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
    runWorkbenchPython(
      `
import json, sys
from pathlib import Path
from workbench_db import patch_artifact_preview
for row in json.load(sys.stdin):
    patch, stats = patch_artifact_preview(Path(sys.argv[1]), row["path"], row["digest"])
    assert row["preview"] == {"patch": patch, "patchStats": stats}, row["path"]
`,
      [dir],
      JSON.stringify(cases),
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
    function compare() {
      const paths = artifactPaths(dir, details);
      assert.ok(paths);
      runWorkbenchPython(
        `
import json, sys
from pathlib import Path
from workbench_db import finding_artifact_paths
details, actual = json.load(sys.stdin)
assert finding_artifact_paths(Path(sys.argv[1]), details) == actual
`,
        [dir],
        JSON.stringify([details, paths]),
      );
      return paths;
    }
    mkdirSync(poc, { recursive: true });
    for (let i = 0; i < 80; i++)
      mkdirSync(join(poc, String(i).padStart(2, "0")));
    for (const file of ["00/z", "79/over-limit", "a", "λ", "CON.txt"])
      writeFileSync(join(poc, file), "");
    symlinkSync(join(poc, "a"), join(dir, reportPath));
    symlinkSync(dir, join(poc, "outside"));
    symlinkSync(join(poc, "a"), join(poc, "link"));
    assert.equal(compare().length, 3);
    unlinkSync(join(dir, reportPath));
    writeFileSync(join(dir, reportPath), "report");
    for (let i = 0; i < 42; i++) writeFileSync(join(poc, "file" + i), "");
    const paths = compare();
    assert.equal(paths.length, 40);
    assert.equal(paths[0], reportPath);
    assert.deepEqual(
      artifactPaths(dir, {
        writeup: { reportPath: "findings/item/../item.md" },
      }),
      [],
    );
  },
);

test(
  "only trusted scan directories expose patch bytes and top-level artifacts",
  linux,
  async () => {
    const parent = await temporary.create("artifact-parent-");
    const dir = join(parent, "scan");
    mkdirSync(dir);
    writeFileSync(join(dir, "patch"), "+edited");
    chmodSync(parent, 0o770);
    assert.equal(scanLocalRegularFile(dir, "patch"), true);
    assert.equal(scanLocalRegularFile(dir, "patch", true), false);
    const digest = "sha256:" + hash("sha256", "+edited");
    assert.deepEqual(patchPreview(dir, "patch", digest), {
      patch: null,
      patchStats: null,
    });
  },
);
