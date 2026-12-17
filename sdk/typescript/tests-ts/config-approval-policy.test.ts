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

test("only a selected profile with a policy overrides the root", async () => {
  const profiles = { unused: { approval_policy: "typo" } };
  expect(await policy({ profiles })).toBe("on-request");
  for (const review of [{}, { approval_policy: null }] as JsonObject[]) {
    const config = {
      approval_policy: "never",
      profile: "review",
      profiles: { ...profiles, review },
    };
    expect(await policy(config)).toBe("never");
  }
});

test("duplicates only matter in the effective scan policy", async () => {
  const duplicate = {
    approval_policy: "never",
    " approval_policy": "on-request",
  };
  const config = {
    ...duplicate,
    profile: "review",
    profiles: { unused: duplicate, review: { approval_policy: "never" } },
  };
  expect(await policy(config)).toBe("never");
  await expect(
    policy({ profile: "review", profiles: { review: duplicate } }),
  ).rejects.toThrow(/Duplicate approval_policy/);
  await expect(
    policy({ ...config, profiles: { review: { approval_policy: null } } }),
  ).rejects.toThrow(/Duplicate approval_policy/);
});

test("file profile policies yield to explicit root overrides", async () => {
  const home = await temporaryDirectory();
  const path = join(home, "review.config.toml");
  const profile = "review";
  await writeFile(path, '" approval_policy " = "never"');
  expect(await policy({ profile }, home)).toBe("never");
  await writeFile(path, 'approval_policy = "nevre"');
  await expect(policy({ profile }, home)).rejects.toThrow(
    /Invalid approval_policy/,
  );
  await writeFile(
    path,
    '" approval_policy " = "never"\napproval_policy = "on-request"',
  );
  await expect(policy({ profile }, home)).rejects.toThrow(
    /Duplicate approval_policy/,
  );
  expect(await policy({ profile, approval_policy: "never" }, home)).toBe(
    "never",
  );
});

test("a granular policy needs the three required flags and only known booleans", async () => {
  const granular = {
    sandbox_approval: false,
    rules: true,
    mcp_elicitations: false,
  };
  expect(await policy({ approval_policy: { granular } })).toBe("on-request");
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
