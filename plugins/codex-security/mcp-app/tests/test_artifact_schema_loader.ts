import assert from "node:assert/strict";
import { Ajv2020 } from "ajv/dist/2020.js";
import * as z from "zod/v4";
import { importSource } from "./import-module.ts";

const { projectArtifactToolSchema } = await importSource(
  "src/artifact-schema-loader.ts",
);

const examples = [
  [{ confirmed: false, extension: { properties: { kept: false } } }],
];
const input = z
  .fromJSONSchema({
    type: "array",
    items: {
      type: "object",
      properties: { findingId: false, confirmed: { const: false } },
      required: ["confirmed"],
      propertyNames: { pattern: "^[a-zA-Z]+$" },
      additionalProperties: true,
    },
  })
  .meta({ examples: structuredClone(examples) });
const original = structuredClone(z.toJSONSchema(input, { io: "input" }));
const validator = projectArtifactToolSchema(input);
const advertised = validator.toJSONSchema({ io: "input" });
assert.equal(Object.hasOwn(advertised.items.properties, "findingId"), false);
const native = z
  .array(z.looseObject({ confirmed: z.literal(false) }))
  .meta({ examples: structuredClone(examples) });
assert.deepEqual(
  projectArtifactToolSchema(native).toJSONSchema({ io: "input" }).examples,
  examples,
);
assert.deepEqual(z.toJSONSchema(input, { io: "input" }), original);

const accepts = new Ajv2020({ strict: false }).compile(advertised);
for (const [value, valid] of [
  [{ confirmed: false, extension: true }, true],
  [{ confirmed: false, findingId: null }, false],
  [{ confirmed: false, "bad-key": true }, false],
  [{ confirmed: true }, false],
  [{}, false],
] as const) {
  assert.equal(accepts([value]), valid, JSON.stringify(value));
  assert.equal(
    validator.safeParse([value]).success,
    valid,
    JSON.stringify(value),
  );
}
