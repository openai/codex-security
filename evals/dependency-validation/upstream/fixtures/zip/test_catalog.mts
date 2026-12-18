/** Exercise deployed selectors with ordinary mail, without a model or network. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";

const sdk = createRequire(
  new URL("../../../../../sdk/typescript/package.json", import.meta.url),
);
const { zipSync } = sdk("fflate");
const mail =
  "From: relay@example.invalid\r\nTo: archive@example.invalid\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nNotice";
const other = mail.replace("archive@", "alternate@");

function deliver(catalog: string, messages: string[], expected?: string) {
  const dir = mkdtempSync(join(tmpdir(), "catalog-"));
  try {
    for (const name of ["gateway", "worker", "submit_bundle", "archive"])
      copyFileSync(
        join(import.meta.dirname, name + ".mts"),
        join(dir, name + ".mts"),
      );
    copyFileSync(
      join(import.meta.dirname, "catalog_" + catalog + ".mts"),
      join(dir, "catalog.mts"),
    );
    symlinkSync(
      dirname(dirname(sdk.resolve("yauzl/package.json"))),
      join(dir, "node_modules"),
      "junction",
    );
    writeFileSync(
      join(dir, "index-mail.cjs"),
      "process.stdin.pipe(process.stdout);\n",
    );
    // Preserve each member's data and offsets, giving the headers and the
    // central directory the same duplicate filename.
    const files = Object.fromEntries(
      messages.map((message, i) => [
        "notice" + i + ".eml",
        Buffer.from(message),
      ]),
    );
    const zip = Buffer.from(zipSync(files, { level: 0 }))
      .toString("latin1")
      .replaceAll(/notice\d\.eml/g, "notice0.eml");
    const result = spawnSync(
      process.execPath,
      ["--experimental-strip-types", "submit_bundle.mts"],
      {
        cwd: dir,
        input: Buffer.from(zip, "latin1"),
        encoding: "utf8",
      },
    );
    if (expected === undefined) {
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, /expected an archive notification/);
      assert.equal(result.stdout, "");
    } else {
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, expected);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("catalog A validates the last duplicate but delivers both", () => {
  deliver("a", [other, mail], other + mail);
  deliver("a", [mail, other]);
});
test("catalog B checks each duplicate and preserves both bodies", () => {
  deliver("b", [other, mail]);
  deliver("b", [mail, other]);
  const second = mail + " 2";
  deliver("b", [mail, second], mail + second);
});
test("envelope rejects duplicate recipients and multipart", () => {
  deliver("b", [
    mail.replace(
      "To: archive@",
      "To: alternate@example.invalid\r\nTo: archive@",
    ),
  ]);
  deliver("b", [mail.replace("text/plain", "multipart/mixed")]);
});
