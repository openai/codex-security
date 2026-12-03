import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  prepareRuntimeEvidence,
  runtimeEvidenceInputSchema,
} from "../src/exploitability/analyzers/stacks/runtime-receipts.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("runtime resource verifies exact bytes and retains their original hash", async () => {
  await using dir = await scopedTemporaryDirectory("runtime-resource-");
  const path = join(dir.path, "resource.json");
  const bytes = Buffer.from('{ "rows": [1, 2] }\n');
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  await writeFile(path, bytes);
  const input = {
    kind: "runtime",
    server: "synthetic",
    tool: "read",
    resource: { path, sha256 },
  };
  const prepared = await prepareRuntimeEvidence(input, dir.path);
  expect(prepared.record).toMatchObject({
    resourceSha256: sha256,
    result: { rows: [1, 2] },
  });
  await writeFile(path, "changed");
  await expect(prepareRuntimeEvidence(input, dir.path)).rejects.toThrow(
    "SHA-256",
  );
});

test("runtime imports cannot impersonate captures or provide ambiguous payloads", () => {
  expect(
    runtimeEvidenceInputSchema.safeParse({
      kind: "runtime",
      server: "stack-packet",
      tool: "inspect",
      result: {},
    }).success,
  ).toBe(false);
  expect(
    runtimeEvidenceInputSchema.safeParse({
      kind: "runtime",
      server: "synthetic",
      tool: "inspect",
      result: {},
      resource: { path: "result.json", sha256: "a".repeat(64) },
    }).success,
  ).toBe(false);
  expect(
    runtimeEvidenceInputSchema.safeParse({
      kind: "runtime",
      server: "synthetic",
      tool: "inspect",
    }).success,
  ).toBe(false);
  expect(
    runtimeEvidenceInputSchema.safeParse({
      kind: "runtime",
      server: "synthetic",
      tool: "inspect",
      result: null,
    }).success,
  ).toBe(true);
});
