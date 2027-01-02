import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const {
  canonicalManifestBytes,
  canonicalManifestDigest,
  contractJson,
  needsNumberReviver,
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

test("ordinary sealed identifiers do not require tracking every JSON token", () => {
  const text = JSON.stringify({
    fingerprint: "codex-security/v1:sha256:" + "3e9d".repeat(16),
    locations: [{ startLine: 1, endLine: 42 }],
  });
  assert.equal(needsNumberReviver(text), false);
});

test("contract numbers preserve decimal markers and reject unsafe integers", () => {
  const parse = (text: string) => parseContractJson(Buffer.from(text));
  assert.equal(
    contractJson(parse('{"a":[1,-2,3],"b":9007199254740991}')),
    '{"a":[1,-2,3],"b":9007199254740991}',
  );
  // Each input has just one token that needs its original spelling.
  for (const [input, expected] of [
    ['{"x":-8.0}', '{"x":-8.0}'],
    ["[8E0]", "[8.0]"],
    ['[{"n":-1.5e1}]', '[{"n":-15.0}]'],
    ["[1,12e-1]", "[1,1.2]"],
    ["[1,\n\t -8e+0]", "[1,-8.0]"],
    ["[1.0000000000000000000001]", "[1.0]"],
  ] as const)
    assert.equal(contractJson(parse(input)), expected);
  for (const input of [
    "9007199254740992",
    "  -9007199254740993",
    "[9007199254740992]",
    "[1,-9007199254740992]",
    '{"x":9007199254740992}',
    '{"x":1e20}',
  ])
    assert.throws(() => parse(input), /Unsafe integer-valued JSON number/);
});
