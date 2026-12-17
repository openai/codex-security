import { expect, test } from "bun:test";
import { type JsonObject, scanApprovalPolicy } from "../src/config.js";

test("only a selected profile with a policy overrides the root", () => {
  const profiles = { unused: { approval_policy: "typo" } };
  expect(scanApprovalPolicy({ profiles })).toBe("on-request");
  for (const review of [{}, { approval_policy: null }] as JsonObject[]) {
    const config = {
      approval_policy: "never",
      profile: "review",
      profiles: { ...profiles, review },
    };
    expect(scanApprovalPolicy(config)).toBe("never");
  }
});

test("a granular policy needs the three required flags and only known booleans", () => {
  const granular = {
    sandbox_approval: false,
    rules: true,
    mcp_elicitations: false,
  };
  expect(scanApprovalPolicy({ approval_policy: { granular } })).toBe(
    "on-request",
  );
  const invalid: JsonObject[] = [
    { bad: true },
    { granular: {} },
    { granular: { ...granular, skill_approval: "false" } },
    { granular: { ...granular, skill_approvl: false } },
    { granular, never: true },
  ];
  for (const approval_policy of invalid)
    expect(() => scanApprovalPolicy({ approval_policy })).toThrow(
      /Invalid approval_policy/,
    );
});
