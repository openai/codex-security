import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const {
  canonicalManifestBytes,
  canonicalManifestDigest,
  contractJson,
  parseContractJson,
} = await importSource("src/contract-json.ts");

test("canonical JSON preserves array positions and rejects missing root values", () => {
  const value = { rows: [1, undefined, 3], omitted: undefined };
  assert.equal(contractJson(value), '{"rows":[1,null,3]}');
  assert.throws(() => canonicalManifestDigest(undefined), TypeError);
});

test("large documents keep identical canonical bytes and seal digests", () => {
  const row = parseContractJson(
    Buffer.from('{"2":"🌐","10":[8.0,null,{},[]],"1":"café"}'),
  );
  const document = { rows: Array(2000).fill(row), omitted: undefined };
  // Numeric member names sort lexically, and the decimal spelling is retained.
  const prettyRow = String.raw`    {
      "1": "caf\u00e9",
      "10": [
        8.0,
        null,
        {},
        []
      ],
      "2": "\ud83c\udf10"
    }`;
  const pretty =
    '{\n  "rows": [\n' + Array(2000).fill(prettyRow).join(",\n") + "\n  ]\n}";
  const bytes = Buffer.from(pretty + "\n");
  assert.deepEqual(canonicalManifestBytes(document), bytes);
  assert.equal(canonicalManifestDigest(document), hash("sha256", bytes));
  assert.equal(contractJson(document, true), pretty);
  assert.equal(contractJson(document), pretty.replace(/\s/g, ""));
});
