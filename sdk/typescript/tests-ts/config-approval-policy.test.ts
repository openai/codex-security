import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  type JsonObject,
  mergedCodexConfig,
  scanApprovalPolicy,
} from "../src/config.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-approval-",
);

async function policy(codexOverrides: JsonObject, home?: string) {
  const config = await mergedCodexConfig({ codexOverrides }, home, "scan");
  return scanApprovalPolicy(config);
}

test("only the effective policy must be unambiguous", async () => {
  const duplicate = {
    approval_policy: "never",
    " approval_policy": "on-request",
  };
  const profiles = { unused: duplicate, review: { approval_policy: "never" } };
  const config = { ...duplicate, profiles };
  expect(await policy({ profiles })).toBe("on-request");
  expect(await policy({ ...config, profile: "review" })).toBe("never");
  await expect(policy({ profile: "unused", profiles })).rejects.toThrow(
    /Duplicate approval_policy/,
  );
  for (const review of [{}, { approval_policy: null }] as JsonObject[]) {
    const active = { profile: "review", profiles: { review } };
    expect(await policy({ ...active, approval_policy: "never" })).toBe("never");
    await expect(policy({ ...active, ...duplicate })).rejects.toThrow(
      /Duplicate approval_policy/,
    );
  }
});

const granular = {
  sandbox_approval: false,
  rules: true,
  mcp_elicitations: false,
};

test("file profile policies yield to explicit root overrides", async () => {
  const home = await temporaryDirectory();
  const path = join(home, "review.config.toml");
  const read = (overrides: JsonObject = {}) =>
    policy({ profile: "review", ...overrides }, home);
  await writeFile(path, '" approval_policy " = "never"');
  expect(await read()).toBe("never");
  await writeFile(path, "[approval_policy.granular]\nunknown=true");
  expect(await read({ approval_policy: { granular } })).toBe("on-request");
  await writeFile(path, 'approval_policy = "nevre"');
  await expect(read()).rejects.toThrow(/Invalid approval_policy/);
  await writeFile(
    path,
    '" approval_policy " = "never"\napproval_policy = "on-request"',
  );
  await expect(read()).rejects.toThrow(/Duplicate approval_policy/);
  expect(await read({ approval_policy: "never" })).toBe("never");
});

test("a granular policy needs the three required flags and only known booleans", async () => {
  const invalid: JsonObject[] = [
    { bad: true },
    { granular: {} },
    { granular: { ...granular, skill_approval: "false" } },
    { granular: { ...granular, skill_approvl: false } },
    { granular, never: true },
  ];
  for (const approval_policy of invalid)
    await expect(policy({ approval_policy })).rejects.toThrow(
      /Invalid approval_policy/,
    );
});
