import { expect, test } from "bun:test";
import { gunzipSync, gzipSync } from "node:zlib";
import { daybreakArchive } from "../scripts/pack-daybreak.mjs";
import { readTarArchive } from "../scripts/package-tar-entries.mjs";
import { archive, paxExtension, tarRecord } from "./package-tar-fixtures.js";

const manifest = {
  name: "@openai/codex-security",
  version: "0.15.2",
  gitHead: "a".repeat(40),
  license: "Apache-2.0",
  bin: {
    cs: "./bin/codex-security.mjs",
    "codex-security": "./bin/codex-security.mjs",
  },
  dependencies: { "@openai/codex": "1.0.0" },
  exports: { ".": "./dist/index.js", "./server": "./dist/server/api.js" },
};
const readme = Buffer.from("Daybreak\n".repeat(100));
const launcher = tarRecord(Buffer.from("#!/usr/bin/env node\n"), {
  name: "package/bin/codex-security.mjs",
  mode: 0o755,
});

function source(overrides: Record<string, unknown> = {}, ...extra: Buffer[]) {
  return gzipSync(
    archive(
      tarRecord(Buffer.from("original"), { name: "package/README.md" }),
      launcher,
      tarRecord(Buffer.from(JSON.stringify({ ...manifest, ...overrides })), {
        name: "package/package.json",
      }),
      ...extra,
    ),
  );
}

test("packs one distinct command while preserving the released SDK and executable records", () => {
  const path = "package/_bundled_plugin/" + "nested/".repeat(15) + "file";
  const sdk = Buffer.concat([
    paxExtension({ path }),
    tarRecord(Buffer.from("retained"), {
      name: "package/placeholder",
      mode: 0o755,
    }),
  ]);
  const { version, tarball } = daybreakArchive(
    source({}, sdk),
    readme,
    manifest.gitHead,
  );
  expect(version).toBe(manifest.version);
  const bytes = gunzipSync(tarball);
  expect(bytes.includes(launcher)).toBe(true);
  expect(bytes.includes(sdk)).toBe(true);
  const { npmFiles } = readTarArchive(bytes);
  expect(npmFiles.size).toBe(4);
  expect(npmFiles.get("package/README.md")).toEqual(readme);
  expect(JSON.parse(npmFiles.get("package/package.json")!.toString())).toEqual({
    ...manifest,
    name: "@openai/daybreak",
    description: "TypeScript SDK and CLI for Daybreak",
    bin: { daybreak: manifest.bin.cs },
  });
});

test("checks the release commit and the replacement README before packing", () => {
  expect(() => daybreakArchive(source(), readme, "b".repeat(40))).toThrow(
    "gitHead must match release commit",
  );
  expect(() =>
    daybreakArchive(source(), Buffer.from("go/synthetic-reference")),
  ).toThrow("internal reference");
});

test("rejects a different source package, overlapping binaries, or unsafe output version", () => {
  for (const overrides of [
    { name: "@openai/daybreak" },
    { bin: { ...manifest.bin, daybreak: manifest.bin.cs } },
    { version: "0.14.0/../../outside" },
  ]) {
    expect(() => daybreakArchive(source(overrides), readme)).toThrow();
  }
});

test("does not repack unsafe paths, links, or ambiguous entries", () => {
  for (const extra of [
    tarRecord(Buffer.alloc(0), { name: "package/../outside" }),
    tarRecord(Buffer.alloc(0), { name: "package/link", type: 0x32 }),
    tarRecord(Buffer.alloc(0), { name: "package/README.md" }),
  ]) {
    expect(() => daybreakArchive(source({}, extra), readme)).toThrow();
  }
});
