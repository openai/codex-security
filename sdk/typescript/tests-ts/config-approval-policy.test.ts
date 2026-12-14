import { describe, expect, test } from "bun:test";
import {
  scanApprovalPolicy,
  validateApprovalPolicyConfiguration,
} from "../src/config.js";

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
        profiles: { unattended: { approval_policy: "never" } },
      }),
    ).toBe("on-request");
  });
});

describe("approval policy configuration validation", () => {
  test("accepts every explicit native policy name without throwing", () => {
    for (const approval_policy of ["untrusted", "on-request", "never"]) {
      expect(() =>
        validateApprovalPolicyConfiguration({ approval_policy }),
      ).not.toThrow();
    }
  });

  test("accepts granular policy tables and omitted values", () => {
    expect(() =>
      validateApprovalPolicyConfiguration({
        profile: "review",
        profiles: {
          review: {
            approval_policy: { granular: { sandbox_approval: false } },
          },
        },
      }),
    ).not.toThrow();
    expect(() => validateApprovalPolicyConfiguration({})).not.toThrow();
  });

  test("rejects an unknown root policy and names the field", () => {
    let failure: unknown;
    try {
      validateApprovalPolicyConfiguration({ approval_policy: "nevre" });
    } catch (error) {
      failure = error;
    }
    expect(failure).toBeInstanceOf(Error);
    const message = (failure as Error).message;
    expect(message).toContain("approval_policy='nevre'");
    expect(message).toContain("granular");
    expect(message).not.toContain("profile");
  });

  test("rejects an unknown policy in the selected profile and names the profile", () => {
    let failure: unknown;
    try {
      validateApprovalPolicyConfiguration({
        approval_policy: "never",
        profile: "review",
        profiles: { review: { approval_policy: "granular-please" } },
      });
    } catch (error) {
      failure = error;
    }
    expect(failure).toBeInstanceOf(Error);
    const message = (failure as Error).message;
    expect(message).toContain("review");
    expect(message).toContain("approval_policy='granular-please'");
  });

  test("rejects non-string, non-table values", () => {
    for (const approval_policy of ["", 7, true]) {
      expect(() =>
        validateApprovalPolicyConfiguration({ approval_policy } as never),
      ).toThrow("is not a valid policy");
    }
  });

  test("ignores unselected profiles, preserving precedence rules", () => {
    expect(() =>
      validateApprovalPolicyConfiguration({
        profiles: { other: { approval_policy: "not-a-policy" } },
      }),
    ).not.toThrow();
  });

  test("run-time hardening surfaces the invalid field through scanRuntimeCodexConfig", async () => {
    const { scanRuntimeCodexConfig } = await import("../src/api.js");
    expect(() => scanRuntimeCodexConfig({ approval_policy: "always" })).toThrow(
      /approval_policy='always'/,
    );
    expect(() => scanRuntimeCodexConfig({})).not.toThrow();
  });
});
