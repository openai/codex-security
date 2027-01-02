import { expect, test } from "bun:test";
import { z } from "zod";
import { parseModelJson } from "../src/validation/schemas.js";

test("model JSON accepts plain values and complete Markdown fences", () => {
  const schema = z.string();
  const value = "embedded ``` marker";
  const json = JSON.stringify(value);
  for (const raw of [
    json,
    "```\n" + json + "\n```",
    "\t```JsOn \r\n\u00a0\r\n" + json + "\r\n```\r\n",
  ]) {
    expect(parseModelJson(raw, schema)).toBe(value);
  }
  expect(() => parseModelJson("```json\n42\n```", schema)).toThrow(z.ZodError);
});

test("model JSON rejects malformed fences and preserves unfenced input", () => {
  const schema = z.number();
  for (const raw of [
    "```json" + "\n".repeat(32_768) + "42",
    "```json\n42\n``` extra",
    "```js\n42\n```",
    "\u00a042",
  ]) {
    expect(() => parseModelJson(raw, schema)).toThrow(SyntaxError);
  }
});
