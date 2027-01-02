import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { readScanFile } from "../src/contract.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const plugin = new URL(
  "../../../plugins/codex-security/mcp-app/src/",
  import.meta.url,
);
const { canonicalManifestBytes, parseContractJson } = await import(
  new URL("contract-json.ts", plugin).href
);
const { sarifSourceHashes } = await import(
  new URL("sarif-source.ts", plugin).href
);

test("contract serialization accepts large reports and deeply nested values", () => {
  let nested: unknown = 0;
  for (let i = 0; i < 258; i++) nested = [nested];
  const document = { metadata: "x".repeat(16 * 1024 * 1024), nested };
  expect(parseContractJson(canonicalManifestBytes(document))).toEqual(document);
});

test("reads large sources and hashes late source lines", async () => {
  await using directory = await scopedTemporaryDirectory("late-source-");
  const scan = directory.path;
  const source =
    "y".repeat(1024 * 1024 + 1) + "\n".repeat(100000) + "root control\n";
  const location = { path: "source.ts", startLine: 100001 };
  await writeFile(join(scan, location.path), source);
  expect((await readScanFile(scan, location.path, "source")).toString()).toBe(
    source,
  );
  const hashes = await sarifSourceHashes(Buffer.from(scan), [location]);
  expect(hashes.get(location)).toBe("41499a4b14756ba2:1");
});
