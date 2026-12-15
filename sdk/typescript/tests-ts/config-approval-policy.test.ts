import { describe, expect, test } from "bun:test";
import { type JsonObject, scanApprovalPolicy } from "../src/config.js";

describe("scan approval policy", () => {
  test.each([undefined, null])(
    "falls back to the root policy when the profile policy is %p",
    (policy) => {
      expect(
        scanApprovalPolicy({
          approval_policy: "never",
          profile: "review",
          profiles: {
            review: policy === undefined ? {} : { approval_policy: policy },
          },
        }),
      ).toBe("never");
    },
  );

  test("ignores unselected profiles and preserves the default policy", () => {
    expect(
      scanApprovalPolicy({
        profiles: { unattended: { approval_policy: "typo" } },
      }),
    ).toBe("on-request");
  });

  test("rejects malformed policy tables", () => {
    const granular = {
      sandbox_approval: false,
      rules: true,
      mcp_elicitations: false,
    };
    const invalid: JsonObject[] = [
      { bad: true },
      { granular: {} },
      { granular: { ...granular, skill_approval: "false" } },
      { granular: { ...granular, skill_approvl: false } },
      { granular, never: true },
    ];
    for (const approval_policy of invalid)
      expect(() => scanApprovalPolicy({ approval_policy })).toThrow(
        /'never' to deny permission requests/,
      );
  });
});
